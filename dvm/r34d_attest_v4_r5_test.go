package dvm

// R34d gt_attest v4, audit round 5 (closure round 2, AUD-ATT4-R5-01, info, CONFIRMED): one challenge needs exactly
// cb = k * bond from ONE key (Challenge line 70; no partial or pooled deposit) and Claim admitted k up to
// maxmb * maxspan = 9000, so a single false claim could ask one watcher for 9000 bonds (900,000,000 atomic at the
// Initialize bond, 18,000,000 at the mainnet bond 2000) and mint unchallenged when no watcher key held that much.
// r5 fix: Initialize line 152 stores maxcb = 3,000,000 atomic (30 DERO); Claim line 130 refuses a bond above it, and
// Freeze line 18 refuses bond > maxcb (so k = 1 is always claimable). One watcher key holding maxcb can challenge ANY
// single claim; a larger false mint must be split into several claims, each challengeable by a different key (the
// pooling the audit asked for, across claims; within one claim the 1:1 deposit stays, GT-B42 / GT-B43). The aggregate
// (the sum of cb over every open false claim) is the stated limit ACCEPTED AUD-ATT4-R5-01 in the sidecar.
//
// The auditor's PoC (TestR34DAuditAttestR2ChallengeCapitalPoC, k = 9000 minted unchallenged) is this regression's
// first assertion, now inverted; the auditor's refuted checks are kept below as a regression.

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

const at4R5MaxCb = uint64(3000000) // Initialize line 152

// at4R5Capital runs the AUD-ATT4-R5-01 checks on src and returns the violations (never fatal on a mutant).
func at4R5Capital(t *testing.T, src, tag string) []string {
	t.Helper()
	var bad []string
	w := gtNew(t, "owner", "miner", "m2", "chal", "w2", "j1", "j2", "j3", "j4", "other")
	w.at(100)
	// Freeze refuses bond > maxcb (line 18); bond = maxcb freezes.
	pre, _, _, err := gtInstallCapped(w.s, src, w.addr["owner"])
	if err != nil {
		t.Fatalf("install %s: %v", tag, err)
	}
	w.owners[pre] = tag + "-freeze"
	params := func(bond uint64) []rpc.Argument {
		return []rpc.Argument{gtU("bond", bond), gtU("reward", 100), gtU("window", at3Window), gtU("commitw", at3Commitw),
			gtU("revealw", at3Revealw), gtU("maxmb", 9), gtU("slash", 10), gtU("minstake", 100000)}
	}
	if err := w.call(pre, "SetMinFrom", "owner", 0, nil, gtU("h", 1)); err != nil {
		bad = append(bad, fmt.Sprintf("SetMinFrom: %v", err))
	}
	if err := w.call(pre, "SetParams", "owner", 0, nil, params(at4R5MaxCb+1)...); err != nil {
		bad = append(bad, fmt.Sprintf("SetParams bond maxcb+1: %v", err))
	}
	if w.call(pre, "Freeze", "owner", 0, nil) == nil {
		return append(bad, fmt.Sprintf("Freeze accepted bond %d above maxcb %d (no claim could ever be made)", at4R5MaxCb+1, at4R5MaxCb))
	}
	if err := w.call(pre, "SetParams", "owner", 0, nil, params(at4R5MaxCb)...); err != nil {
		bad = append(bad, fmt.Sprintf("SetParams bond maxcb: %v", err))
	}
	if err := w.call(pre, "Freeze", "owner", 0, nil); err != nil {
		bad = append(bad, fmt.Sprintf("Freeze refused bond = maxcb: %v", err))
	}

	scid := at4R4Install(t, w, src, tag, 0)
	mc, ok := w.vOptU(scid, "maxcb")
	if !ok || mc != at4R5MaxCb {
		return append(bad, fmt.Sprintf("Initialize stores maxcb %d (present %v), want %d", mc, ok, at4R5MaxCb))
	}
	bond, _ := w.vOptU(scid, "bond")
	maxmb, _ := w.vOptU(scid, "maxmb")
	maxspan, _ := w.vOptU(scid, "maxspan")
	reward, _ := w.vOptU(scid, "reward")
	// the auditor's PoC claim: k = maxmb * maxspan = 9000, cb = 9000 * bond. Refused now.
	w.at(3000)
	kPoC := maxmb * maxspan
	if w.call(scid, "Claim", "miner", kPoC*bond, nil, gtU("from", 1000), gtU("upto", 1000+maxspan-1), gtU("k", kPoC)) == nil {
		return append(bad, fmt.Sprintf("Claim k = %d with cb = %d (above maxcb %d) accepted: one watcher must hold it all", kPoC, kPoC*bond, mc))
	}
	kmax := mc / bond // 30 at the Initialize bond 100,000
	if w.call(scid, "Claim", "miner", (kmax+1)*bond, nil, gtU("from", 1000), gtU("upto", 1009), gtU("k", kmax+1)) == nil {
		return append(bad, fmt.Sprintf("Claim k = %d (cb %d, one share above maxcb) accepted", kmax+1, (kmax+1)*bond))
	}
	// a large false mint now needs several claims; two false claims at the cap from two attacker keys, each challenged
	// by a DIFFERENT watcher key that deposits exactly maxcb, both rejected, nothing minted.
	for _, j := range []string{"j1", "j2", "j3", "j4"} { // a juror's whole free stake is escrowed per dispute
		if err := w.call(scid, "Stake", j, 500000, nil); err != nil {
			bad = append(bad, fmt.Sprintf("Stake %s: %v", j, err))
		}
	}
	claims := []struct{ who, watcher, ja, jb string }{{"miner", "chal", "j1", "j2"}, {"m2", "w2", "j3", "j4"}}
	for i, c := range claims {
		if err := w.call(scid, "Claim", c.who, kmax*bond, nil, gtU("from", 1000), gtU("upto", 1009), gtU("k", kmax)); err != nil {
			return append(bad, fmt.Sprintf("Claim at the cap k = %d (cb %d = maxcb) by %s refused: %v", kmax, kmax*bond, c.who, err))
		}
		if cb, _ := w.vOptU(scid, fmt.Sprintf("c%dcb", i)); cb != mc {
			bad = append(bad, fmt.Sprintf("c%dcb %d, want maxcb %d", i, cb, mc))
		}
		if w.call(scid, "Challenge", c.watcher, mc-1, nil, gtU("i", uint64(i))) == nil {
			bad = append(bad, fmt.Sprintf("claim %d: a challenge below cb accepted", i))
		}
		if err := w.call(scid, "Challenge", c.watcher, mc, nil, gtU("i", uint64(i))); err != nil {
			bad = append(bad, fmt.Sprintf("claim %d: watcher %s with maxcb refused: %v", i, c.watcher, err))
		}
		for _, j := range []string{c.ja, c.jb} {
			if err := w.call(scid, "CommitVote", j, 0, nil, gtU("i", uint64(i)), gtS("h", at4CommitVote(scid, uint64(i), 0, "r5"+j, w.gtAuditAddr(j)))); err != nil {
				bad = append(bad, fmt.Sprintf("claim %d: CommitVote %s: %v", i, j, err))
			}
		}
	}
	w.at(3000 + at3Window + at3Commitw + 1)
	for i, c := range claims {
		for _, j := range []string{c.ja, c.jb} {
			if err := w.call(scid, "RevealVote", j, 0, nil, gtU("i", uint64(i)), gtU("vote", 0), gtS("salt", "r5"+j)); err != nil {
				bad = append(bad, fmt.Sprintf("claim %d: RevealVote %s: %v", i, j, err))
			}
		}
	}
	w.at(3000 + at3Window + at3Commitw + at3Revealw + 1)
	for i, c := range claims {
		if err := w.call(scid, "Finalize", "other", 0, nil, gtU("i", uint64(i))); err != nil {
			bad = append(bad, fmt.Sprintf("claim %d: Finalize: %v", i, err))
		}
		if s, _ := w.vOptU(scid, fmt.Sprintf("c%ds", i)); s != 3 {
			bad = append(bad, fmt.Sprintf("claim %d: status %d, want 3 (rejected)", i, s))
		}
		if err := w.call(scid, "ClaimChallenger", c.watcher, 0, nil, gtU("i", uint64(i))); err != nil {
			bad = append(bad, fmt.Sprintf("claim %d: ClaimChallenger %s: %v", i, c.watcher, err))
		}
	}
	if m, _ := w.vOptU(scid, "minted"); m != 0 {
		bad = append(bad, fmt.Sprintf("minted %d after two rejected claims (k %d each, reward %d)", m, kmax, reward))
	}
	if o, _ := w.vOptU(scid, "owed"); o != 0 {
		bad = append(bad, fmt.Sprintf("owed %d after both watchers pulled", o))
	}
	return bad
}

// AUD-ATT4-R5-01: the per-claim challenge capital is bounded by maxcb, on the current source; three planted mutants
// (the Claim cap removed, Initialize maxcb = 9000 bonds, the Freeze bond check removed) are each reported.
func TestR34DAttestV4R5ChallengeCapitalBounded(t *testing.T) {
	src := at4Code(t)
	if bad := at4R5Capital(t, src, "gt_attest_v4"); len(bad) != 0 {
		t.Fatalf("CAPITAL: %v", bad)
	}
	for _, m := range [][2]string{
		{" || DEROVALUE() > LOAD(\"maxcb\") THEN GOTO 900", " THEN GOTO 900"},
		{"152 STORE(\"maxcb\", 3000000)\n", "152 STORE(\"maxcb\", 900000000)\n"},
		{"18 IF LOAD(\"bond\") > LOAD(\"maxcb\") THEN GOTO 900\n", ""},
	} {
		if strings.Count(src, m[0]) != 1 {
			t.Fatalf("mutant anchor %q not found once", m[0])
		}
		if bad := at4R5Capital(t, strings.Replace(src, m[0], m[1], 1), "mutant"); len(bad) == 0 {
			t.Fatalf("CAPITAL: mutant %q -> %q not reported", m[0], m[1])
		} else {
			t.Logf("mutant %q CAUGHT: %s", strings.TrimSpace(m[0]), bad[0])
		}
	}
	b, err := os.ReadFile("../gametheory/contracts/r34/gt_attest_v4.md")
	if err != nil {
		t.Fatalf("sidecar: %v", err)
	}
	for _, need := range []string{"ACCEPTED AUD-ATT4-R5-01", "`maxcb` = 3,000,000", "Initialize line 152", "Claim line 130", "Freeze line 18"} {
		if !strings.Contains(string(b), need) {
			t.Fatalf("SIDECAR: the sidecar does not state %s", need)
		}
	}
	t.Logf("AUD-ATT4-R5-01 fixed: the k = 9000 claim (cb 9000 bonds) is refused; cb <= maxcb %d per claim; two cap-size false "+
		"claims are rejected by two watchers holding maxcb each; Freeze refuses bond > maxcb", at4R5MaxCb)
}

// The auditor's refuted checks (round 5), kept as a regression: private functions are not callable; Initialize cannot
// run twice; a challenger cannot commit and a juror cannot challenge; ClaimJuror / ClaimChallenger before Finalize
// refused; Challenge after the window and Finalize at the window refused; owed returns to 0 and the SC conserves after
// a tie with 3 challengers (one in a later block) and after a rejection with 3 challengers.
func TestR34DAttestV4R5RefutedChecks(t *testing.T) {
	w, scid := at4Ready(t, "c2", "c3")
	priv := map[string][]rpc.Argument{
		"mk":     {gtU("from", 1), gtU("upto", 1), gtU("k", 1), gtU("b", 1), gtU("cb", 1), gtU("g", 0)},
		"cclaim": {gtU("i", 0), gtS("who", w.raw("other"))},
		"jclaim": {gtU("i", 0), gtS("who", w.raw("other"))},
	}
	for _, e := range []string{"mk", "cclaim", "jclaim"} {
		a := append(rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
			{Name: rpc.SCID, DataType: rpc.DataHash, Value: scid}, {Name: "entrypoint", DataType: rpc.DataString, Value: e}}, priv[e]...)
		if _, _, err := w.s.RunSC(map[crypto.Hash]uint64{}, a, w.addr["other"], 0); err == nil || !strings.Contains(err.Error(), "Upper") {
			t.Fatalf("private %s callable: %v", e, err)
		}
	}
	w.mustFail(scid, "Initialize", "other", 0, nil, "second Initialize")
	for _, j := range []string{"j1", "j2", "c3"} {
		w.must(scid, "Stake", j, 500000, nil)
	}
	b := gtBond
	for round, h := range []uint64{1000, 5000} {
		i := uint64(round)
		w.at(h)
		w.must(scid, "Claim", "miner", b, nil, gtU("from", h-1), gtU("upto", h-1), gtU("k", 1))
		w.mustFail(scid, "Finalize", "other", 0, nil, "inside window", gtU("i", i))
		w.must(scid, "Challenge", "chal", b, nil, gtU("i", i))
		w.must(scid, "Challenge", "c2", b, nil, gtU("i", i))
		w.vote4(scid, i, "c3", 0, "c3") // c3 is a juror: it cannot challenge
		w.mustFail(scid, "Challenge", "c3", b, nil, "juror challenges", gtU("i", i))
		w.mustFail(scid, "CommitVote", "chal", 0, nil, "challenger commits", gtU("i", i), gtS("h", strings.Repeat("0", 64)))
		w.at(h + 1)
		w.must(scid, "Challenge", "other", b, nil, gtU("i", i)) // later block
		w.mustFail(scid, "ClaimChallenger", "chal", 0, nil, "before Finalize", gtU("i", i))
		w.mustFail(scid, "ClaimJuror", "c3", 0, nil, "before Finalize", gtU("i", i))
		w.at(h + at3Window + 1)
		w.mustFail(scid, "Challenge", "j2", b, nil, "after window", gtU("i", i))
		w.at(h + at3Window + at3Commitw + 1)
		if round == 1 {
			w.must(scid, "RevealVote", "c3", 0, nil, gtU("i", i), gtU("vote", 0), gtS("salt", "c3"))
		}
		w.at(h + at3Window + at3Commitw + at3Revealw)
		w.mustFail(scid, "Finalize", "other", 0, nil, "at reveal end", gtU("i", i))
		w.at(h + at3Window + at3Commitw + at3Revealw + 1)
		w.must(scid, "Finalize", "other", 0, nil, gtU("i", i))
		want := uint64(4)
		if round == 1 {
			want = 3
		}
		if s := w.readU(scid, fmt.Sprintf("c%ds", i)); s != want {
			t.Fatalf("round %d status %d want %d", round, s, want)
		}
		for _, c := range []string{"chal", "c2", "other"} {
			w.must(scid, "ClaimChallenger", c, 0, nil, gtU("i", i))
		}
		w.must(scid, "ClaimJuror", "c3", 0, nil, gtU("i", i))
		if o := w.readU(scid, "owed"); o != 0 {
			t.Fatalf("round %d: owed %d after every pull", round, o)
		}
		at4Conserve(w, scid, 0, "j1", "j2", "c3")
	}
	t.Logf("REFUTED: 3 private functions uncallable, Initialize once, role exclusion both ways, no settle before Finalize, " +
		"window edges exact, owed 0 and conservation after a tie and a rejection with 3 challengers (2 first-block)")
}
