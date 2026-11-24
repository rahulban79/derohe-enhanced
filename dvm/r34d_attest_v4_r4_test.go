package dvm

// R34d gt_attest v4, audit round 4 (AUD-ATT4-R4-01..02): the auditor's PoCs (TestR34DAuditAttestR1FallbackRoundingPoC,
// TestR34DAuditAttestR1MaxmbAboveRulePoC) turned into regressions, plus the auditor's refuted checks kept as a
// regression. Each regression runs its check on the current source (it must hold) and on a planted mutant that
// restores the defect (the same check must report it).

import (
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// at4R4Params are the SetParams arguments of a run (maxmb is set per case).
func at4R4Params(maxmb, slash uint64) []rpc.Argument {
	return []rpc.Argument{gtU("bond", gtBond), gtU("reward", 100), gtU("window", at3Window), gtU("commitw", at3Commitw),
		gtU("revealw", at3Revealw), gtU("maxmb", maxmb), gtU("slash", slash), gtU("minstake", 100000)}
}

// at4R4Install installs src; when slash != 0 it calls SetParams(maxmb 9, slash) first; then SetMinFrom(1), Freeze.
func at4R4Install(t *testing.T, w *gtWorld, src, tag string, slash uint64) crypto.Hash {
	t.Helper()
	scid, _, _, err := gtInstallCapped(w.s, src, w.addr["owner"])
	if err != nil {
		t.Fatalf("install %s: %v", tag, err)
	}
	w.owners[scid] = tag
	if slash != 0 {
		w.must(scid, "SetParams", "owner", 0, nil, at4R4Params(9, slash)...)
	}
	w.must(scid, "SetMinFrom", "owner", 0, nil, gtU("h", 1))
	w.must(scid, "Freeze", "owner", 0, nil)
	return scid
}

// at4R4Case is one AUD-ATT4-R4-01 scenario: nc coherent jurors (weights maxstake - k * step) reject a false claim,
// nu jurors at maxstake commit and never reveal, ny jurors at maxstake reveal the lie (yes); slash 0 = the default 10.
type at4R4Case struct {
	nc, nu, ny int
	step       uint64
	slash      uint64
	small      bool // pot * w fits in 64 bits (the former exact branch)
}

// at4R4Payout runs c on src and returns the violations of the stated rule (empty = it holds): every coherent juror is
// paid exactly floor(pot * w / cwin) (big-integer reference), the pot reaches the overflow branch (pot > (2^64-1)/w)
// for every coherent juror, and the treasury gains at most one atomic unit per juror plus one. It also returns the
// largest ClaimJuror compute gas measured on the coherent jurors.
func at4R4Payout(t *testing.T, src, tag string, c at4R4Case) (bad []string, pot, cwin, gas uint64) {
	t.Helper()
	coh := r33Names("c", c.nc)
	unr := r33Names("u", c.nu)
	liar := r33Names("y", c.ny)
	all := append(append(append([]string{}, coh...), unr...), liar...)
	w := gtNew(t, append([]string{"owner", "miner", "chal", "other"}, all...)...)
	w.at(100)
	scid := at4R4Install(t, w, src, tag, c.slash)
	ms := w.readU(scid, "maxstake")
	wt := map[string]uint64{}
	for k, n := range coh {
		wt[n] = ms - uint64(k)*c.step
	}
	for _, n := range append(append([]string{}, unr...), liar...) {
		wt[n] = ms
	}
	for _, n := range all {
		w.must(scid, "Stake", n, wt[n], nil)
	}
	w.at(1000)
	w.must(scid, "Claim", "miner", gtBond, nil, gtU("from", 999), gtU("upto", 999), gtU("k", 1))
	w.must(scid, "Challenge", "chal", gtBond, nil, gtU("i", 0))
	for _, n := range coh {
		w.vote4(scid, 0, n, 0, "s"+n)
	}
	for _, n := range append(append([]string{}, unr...), liar...) {
		w.vote4(scid, 0, n, 1, "s"+n)
	}
	w.at(1000 + at3Window + at3Commitw + 1)
	for _, n := range coh {
		w.must(scid, "RevealVote", n, 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "s"+n))
	}
	for _, n := range liar {
		w.must(scid, "RevealVote", n, 0, nil, gtU("i", 0), gtU("vote", 1), gtS("salt", "s"+n))
	}
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	if s := w.readU(scid, "c0s"); s != 3 {
		t.Fatalf("PAYOUT %s: claim not rejected (status %d)", tag, s)
	}
	pot, cwin = w.readU(scid, "c0pot"), w.readU(scid, "c0cwin")
	tr0 := w.readU(scid, "treasury")
	sum := uint64(0)
	for _, n := range coh {
		if !c.small && pot <= ^uint64(0)/wt[n] {
			t.Fatalf("PAYOUT %s: pot %d does not reach the overflow branch for %s (w %d)", tag, pot, n, wt[n])
		}
		exact := new(big.Int).Div(new(big.Int).Mul(new(big.Int).SetUint64(pot), new(big.Int).SetUint64(wt[n])), new(big.Int).SetUint64(cwin))
		before := w.readU(scid, "c0paid")
		a := rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
			{Name: rpc.SCID, DataType: rpc.DataHash, Value: scid}, {Name: "entrypoint", DataType: rpc.DataString, Value: "ClaimJuror"}, gtU("i", 0)}
		gc, _, err := w.s.RunSC(map[crypto.Hash]uint64{}, a, w.addr[n], 0)
		if err != nil {
			t.Fatalf("PAYOUT %s: ClaimJuror by %s: %v", tag, n, err)
		}
		if gc > gas {
			gas = gc
		}
		got := w.readU(scid, "c0paid") - before
		sum += got
		if !exact.IsUint64() || got != exact.Uint64() {
			bad = append(bad, fmt.Sprintf("%s (w %d) paid %d, floor(pot*w/cwin) = %s", n, wt[n], got, exact.String()))
		}
	}
	for _, n := range append(append([]string{}, unr...), liar...) {
		w.must(scid, "ClaimJuror", n, 0, nil, gtU("i", 0))
	}
	if sum > pot {
		bad = append(bad, fmt.Sprintf("coherent jurors paid %d > pot %d", sum, pot))
	}
	gain := w.readU(scid, "treasury") - tr0
	if bound := uint64(len(all)) + 1; gain > bound {
		bad = append(bad, fmt.Sprintf("treasury +%d > stated bound %d (one per juror plus one)", gain, bound))
	}
	w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", 0))
	at4Conserve(w, scid, 0, all...)
	return bad, pot, cwin, gas
}

// at4R4OldFallback is the round-3 payout (exact product when pot * w fits in 64 bits, else a 10^-6 scaled share),
// planted as the AUD-ATT4-R4-01 mutant in place of jclaim lines 150-177.
const at4R4OldFallback = "150 IF x > 18446744073709551615 / w THEN GOTO 170\n155 LET pay = x * w / cwin\n160 GOTO 180\n" +
	"170 LET pay = x / 1000000 * (w * 1000000 / cwin) + x % 1000000 * (w * 1000000 / cwin) / 1000000\n"

const at4R4ExactEnd = "177 LET pay = x / cwin * w + pay\n"

func at4R4FallbackMutant(t *testing.T, src string) string {
	t.Helper()
	i, j := strings.Index(src, "150 LET m = 1073741824\n"), strings.Index(src, at4R4ExactEnd)
	if i < 0 || j < i || strings.Count(src, at4R4ExactEnd) != 1 {
		t.Fatalf("PAYOUT: exact-division block (jclaim lines 150-177) not found")
	}
	return src[:i] + at4R4OldFallback + src[j+len(at4R4ExactEnd):]
}

// AUD-ATT4-R4-01 (info, CONFIRMED): jclaim's overflow fallback truncated w/cwin to 6 decimals, so a coherent juror lost
// up to pot/1e6 and the shortfall went to the owner's treasury (above the stated "one per juror plus one"). r34d:
// jclaim lines 150-177 compute floor(pot * w / cwin) exactly for every pot: pay = floor(pot / cwin) * w +
// floor((pot % cwin) * w / cwin), the last term by binary long multiplication over bits 30..0 of w (w <= maxstake =
// 10^9 < 2^30, Initialize line 110, never written elsewhere; the running remainder e stays below 3 * cwin, so it is
// exact while cwin < (2^64-1)/3; cwin is escrowed DERO, below the total supply). Case A is the auditor's (3 coherent at maxstake, 185 unrevealed, slash 10); case B (slash 100, 25 coherent
// of distinct weights, 30 unrevealed + 10 liars) has (pot % cwin) * w > 2^64, so q * w + r * w / cwin would wrap.
// Case C (5 coherent, 2 liars, small pot) checks the same exactness where the former exact branch ran. The round-3
// payout, planted as a mutant, is reported in A and B (in C it was exact, so the mutant is not required to differ).
func TestR34DAttestV4R4FallbackExact(t *testing.T) {
	src := at4Code(t)
	ms := uint64(0)
	{
		w, scid := at4Ready(t)
		ms = w.readU(scid, "maxstake")
	}
	if ms >= 1<<30 || strings.Count(src, "STORE(\"maxstake\"") != 1 {
		t.Fatalf("PAYOUT: the loop covers w < 2^31 only; maxstake %d must stay < 2^30 and be stored once (Initialize)", ms)
	}
	cases := []at4R4Case{{nc: 3, nu: 185, slash: 0}, {nc: 25, nu: 30, ny: 10, step: 10000019, slash: 100},
		{nc: 5, ny: 2, step: 123456789, slash: 0, small: true}}
	for i, c := range cases {
		bad, pot, cwin, gas := at4R4Payout(t, src, "gt_attest_v4", c)
		if len(bad) != 0 {
			t.Fatalf("PAYOUT case %d: %v", i, bad)
		}
		t.Logf("case %d: pot %d, cwin %d: every coherent juror paid floor(pot*w/cwin) exactly; ClaimJuror compute gas <= %d", i, pot, cwin, gas)
		if c.small {
			continue
		}
		mbad, _, _, _ := at4R4Payout(t, at4R4FallbackMutant(t, src), "mut", c)
		if len(mbad) == 0 {
			t.Fatalf("PAYOUT case %d: the 10^-6 fallback mutant passed the check", i)
		}
		t.Logf("case %d mutant reported: %s (+%d more)", i, mbad[0], len(mbad)-1)
	}
	t.Logf("AUD-ATT4-R4-01 fixed: juror pay is exact in 3/3 cases (2 above the former overflow limit); the treasury gain stays <= one per juror plus one; 2/2 mutant runs reported")
}

// at4R4Maxmb checks the AUD-ATT4-R4-02 rule on src: maxmb is stored as BLOCK_TIME - MINIBLOCK_HIGHDIFF (9, the normal
// miniblocks of a block, M1); Claim with k = 10 * span is refused, k = 9 * span accepted and minted unchallenged;
// SetParams with maxmb 10 refused, 9 accepted. Returns the violations.
func at4R4Maxmb(t *testing.T, src, tag string) []string {
	t.Helper()
	var bad []string
	normal := config.BLOCK_TIME - config.MINIBLOCK_HIGHDIFF
	w := gtNew(t, "owner", "miner", "other")
	w.at(100)
	pre, _, _, err := gtInstallCapped(w.s, src, w.addr["owner"])
	if err != nil {
		t.Fatalf("install %s: %v", tag, err)
	}
	w.owners[pre] = tag + "-params"
	if err := w.call(pre, "SetParams", "owner", 0, nil, at4R4Params(normal+1, 10)...); err == nil {
		bad = append(bad, fmt.Sprintf("SetParams accepted maxmb %d", normal+1))
	}
	if err := w.call(pre, "SetParams", "owner", 0, nil, at4R4Params(normal, 10)...); err != nil {
		bad = append(bad, fmt.Sprintf("SetParams refused maxmb %d: %v", normal, err))
	}
	scid := at4R4Install(t, w, src, tag, 0)
	if m := w.readU(scid, "maxmb"); m != normal {
		bad = append(bad, fmt.Sprintf("Initialize stores maxmb %d, want %d", m, normal))
	}
	span := uint64(3) // r5 (AUD-ATT4-R5-01): 10 * span * gtBond = 3,000,000 = maxcb, so only the maxmb rule can refuse it
	w.at(1000)
	if err := w.call(scid, "Claim", "miner", 10*span*gtBond, nil, gtU("from", 1000-span), gtU("upto", 999), gtU("k", 10*span)); err == nil {
		bad = append(bad, fmt.Sprintf("Claim k = %d over %d blocks accepted (M1 maximum %d)", 10*span, span, normal*span))
		return bad
	}
	w.must(scid, "Claim", "miner", normal*span*gtBond, nil, gtU("from", 1000-span), gtU("upto", 999), gtU("k", normal*span))
	w.at(1000 + at3Window + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	w.tokenIs(scid, "miner", normal*span*w.readU(scid, "reward"))
	return bad
}

// AUD-ATT4-R4-02 (info, CONFIRMED): maxmb = 10 (SetParams up to 100) admitted k no key can have under the M1 rule (9
// normal miniblocks per block, blockchain/miniblocks_consensus.go). r34d: Initialize line 70 stores maxmb 9 and
// SetParams line 55 refuses maxmb > 9. Mutants: Initialize maxmb 10, and the SetParams bound back to 100; each reported.
func TestR34DAttestV4R4MaxmbNormalSlots(t *testing.T) {
	if config.BLOCK_TIME-config.MINIBLOCK_HIGHDIFF != 9 {
		t.Fatalf("BLOCK_TIME - MINIBLOCK_HIGHDIFF = %d; the contract constant 9 must follow it", config.BLOCK_TIME-config.MINIBLOCK_HIGHDIFF)
	}
	src := at4Code(t)
	if bad := at4R4Maxmb(t, src, "gt_attest_v4"); len(bad) != 0 {
		t.Fatalf("MAXMB: %v", bad)
	}
	for _, m := range [][2]string{
		{"70 STORE(\"maxmb\", 9)\n", "70 STORE(\"maxmb\", 10)\n"},
		{"|| maxmb > 9 THEN GOTO 900", "|| maxmb > 100 THEN GOTO 900"},
	} {
		if strings.Count(src, m[0]) != 1 {
			t.Fatalf("MAXMB: anchor not found: %q", m[0])
		}
		bad := at4R4Maxmb(t, strings.Replace(src, m[0], m[1], 1), "mut")
		if len(bad) == 0 {
			t.Fatalf("MAXMB: the mutant %q passed the check", strings.TrimSpace(m[1]))
		}
		t.Logf("mutant %q reported: %v", strings.TrimSpace(m[1]), bad)
	}
	t.Logf("AUD-ATT4-R4-02 fixed: maxmb = 9 = BLOCK_TIME - MINIBLOCK_HIGHDIFF; k = 100 over 10 blocks refused, k = 90 minted; SetParams maxmb 10 refused; 2/2 mutants reported")
}

// The auditor's refuted checks (round 4), kept as a regression: the zero signer (anonymous ring) cannot stake, claim,
// challenge, unstake, pull or ReClaim; double Finalize / pull / settle and ReClaim of a rejection revert.
func TestR34DAttestV4R4RefutedChecks(t *testing.T) {
	w, scid := at4Ready(t)
	w.must(scid, "Stake", "j1", 500000, nil)
	w.at(1000)
	b := gtBond
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 999), gtU("upto", 999), gtU("k", 1))
	for _, e := range []string{"Stake", "Claim", "Challenge", "Unstake", "ClaimChallenger", "ClaimJuror", "ReClaim"} {
		var err error
		switch e {
		case "Claim":
			err = w.callAnon(scid, e, 0, gtU("from", 998), gtU("upto", 998), gtU("k", 1))
		case "Challenge", "ClaimChallenger", "ClaimJuror", "ReClaim":
			err = w.callAnon(scid, e, 0, gtU("i", 0))
		case "Unstake":
			err = w.callAnon(scid, e, 0, gtU("amount", 1))
		default:
			err = w.callAnon(scid, e, 0)
		}
		if err == nil {
			t.Fatalf("anonymous %s succeeded", e)
		}
	}
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 0))
	w.vote4(scid, 0, "j1", 0, "x")
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "x"))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	w.mustFail(scid, "Finalize", "other", 0, nil, "twice", gtU("i", 0))
	w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", 0))
	w.mustFail(scid, "ClaimChallenger", "chal", 0, nil, "twice", gtU("i", 0))
	w.mustFail(scid, "ClaimChallengerFor", "other", 0, nil, "pulled", gtU("i", 0), gtU("n", 0))
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	w.mustFail(scid, "ClaimJuror", "j1", 0, nil, "twice", gtU("i", 0))
	w.mustFail(scid, "ReClaim", "miner", b+b, nil, "rejected claims cannot be re-opened", gtU("i", 0))
	at4Conserve(w, scid, 0, "j1")
	t.Logf("anonymous refused on 7 entrypoints; double Finalize / pull / settle and ReClaim of a rejection refused")
}
