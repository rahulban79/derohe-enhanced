package dvm

// R34 close GT-B58 (dero-game-theory-rft §7 GT-B58): the DVM gas census rebuilt from the CURRENT contract sources
// (gtCodeV3 / gtCodeV4: gametheory/contracts/*.bas and r34/*.bas), keyed by contract VERSION (the file and the first
// 12 hex of the sha256 of its bytes, e.g. "gt_audit.bas#f214843a190e:Settle"), written fresh: no merge with an
// earlier file (the old census, dumpGas in r32_gametheory_test.go, max-merges into GT_GAS_OUT and measures the frozen
// R33 sources, so a removed entrypoint such as gt_prize WithdrawTreasury never left it). Tests only; no DVM change.
//
// TestR34GasCensusVersioned drives every exported entrypoint of each current contract through a successful call in
// a fresh simulator world (the chain's install cap applies: gtInstallCapped / p4InstallArgs) and records, per
// version:entrypoint, the max compute and storage gas over its SUCCESSFUL calls and the call count. With
// GT_GAS_CENSUS_V3_OUT set it writes {"versions": {file: sha12}, "gas": {...}, "unmeasured": {...}} there (sizing
// reads it, harness/gametheory/sizing.py census_for). The test fails when a contract's Initialize is not measured,
// when an entry names a function the source does not export, or when an exported entrypoint of the cycle's contracts
// is unmeasured without being listed (the census never claims a measurement it does not hold).
// R34h GT-B58: the census also covers the LIVE r34/ generations (gcLive: attest v4, audit v3.4, prize v3.2, service
// v3.1, beacon v3, and pool v4's revision entrypoints), measured through the suites that prove them with gtCallTap,
// attributed by the sha256 of the code each SC holds; 12 versions in one fresh file.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

type gcCensus struct {
	t        *testing.T
	gas      map[string][3]uint64 // version:entry -> max compute, max storage, successful calls
	versions map[string]string    // file -> sha12
	failed   map[string]string    // version:entry -> the last error of an attempt that did not succeed
}

func gcNew(t *testing.T) *gcCensus {
	return &gcCensus{t: t, gas: map[string][3]uint64{}, versions: map[string]string{}, failed: map[string]string{}}
}

// gcLabel: the version label of a contract file (rel to gametheory/contracts/).
func (c *gcCensus) gcLabel(rel string) string {
	c.t.Helper()
	b, err := os.ReadFile("../gametheory/contracts/" + rel)
	if err != nil {
		c.t.Fatalf("read %s: %v", rel, err)
	}
	h := sha256.Sum256(b)
	c.versions[rel] = hex.EncodeToString(h[:])[:12]
	return rel + "#" + c.versions[rel]
}

// exports: the exported Functions of the contract behind a version label (a call to a missing entrypoint panics in
// the Simulator's RunSC, TestR34RobustMalformedArgsNoCrash pins that, so the census only calls what exists).
func (c *gcCensus) exports(label string) map[string]bool {
	rel := strings.SplitN(label, "#", 2)[0]
	out := map[string]bool{}
	for _, f := range gcExported(c.t, rel) {
		out[f] = true
	}
	return out
}

func (c *gcCensus) note(k string, gc, gs uint64) {
	g := c.gas[k]
	if gc > g[0] {
		g[0] = gc
	}
	if gs > g[1] {
		g[1] = gs
	}
	g[2]++
	c.gas[k] = g
	delete(c.failed, k)
}

// call runs one entrypoint (the gtWorld.call argument layout) and records its gas only when it succeeds.
func (c *gcCensus) call(w *gtWorld, sc crypto.Hash, label, entry, signer string, dero uint64, assets map[crypto.Hash]uint64, args ...rpc.Argument) error {
	c.t.Helper()
	in := map[crypto.Hash]uint64{}
	if dero > 0 {
		in[crypto.ZEROHASH] = dero
	}
	for k, v := range assets {
		in[k] = v
	}
	a := append(rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
		{Name: rpc.SCID, DataType: rpc.DataHash, Value: sc}, {Name: "entrypoint", DataType: rpc.DataString, Value: entry}}, args...)
	gc, gs, err := w.s.RunSC(in, a, w.addr[signer], 0)
	k := label + ":" + entry
	if err != nil {
		if _, ok := c.gas[k]; !ok {
			c.failed[k] = err.Error()
		}
		return err
	}
	c.note(k, gc, gs)
	return nil
}

// must: a call the scenario needs to succeed (its state is the next call's precondition).
func (c *gcCensus) must(w *gtWorld, sc crypto.Hash, label, entry, signer string, dero uint64, assets map[crypto.Hash]uint64, args ...rpc.Argument) {
	c.t.Helper()
	if err := c.call(w, sc, label, entry, signer, dero, assets, args...); err != nil {
		c.t.Fatalf("census %s:%s by %s: %v", label, entry, signer, err)
	}
}

func (c *gcCensus) install(w *gtWorld, rel, owner string) (crypto.Hash, string) {
	c.t.Helper()
	label := c.gcLabel(rel)
	scid, gc, gs, err := gtInstallCapped(w.s, gtCodeV3(c.t, rel), w.addr[owner])
	if err != nil {
		c.t.Fatalf("census install %s: %v", rel, err)
	}
	c.note(label+":Initialize", gc, gs)
	w.owners[scid] = label
	return scid, label
}

// fromWorld copies the gas a helper-driven scenario recorded under owner label `from` (every call of those helpers
// is checked by the vLedger model to succeed, vLedger.do) into the census under `label`.
func (c *gcCensus) fromWorld(w *gtWorld, from, label string) {
	for k, v := range w.gas {
		if strings.HasPrefix(k, from+":") {
			e := strings.TrimPrefix(k, from+":")
			g := c.gas[label+":"+e]
			if v[0] > g[0] {
				g[0] = v[0]
			}
			if v[1] > g[1] {
				g[1] = v[1]
			}
			g[2]++
			c.gas[label+":"+e] = g
			delete(c.failed, label+":"+e)
		}
	}
}

var gcFuncRx = regexp.MustCompile(`(?m)^Function\s+([A-Z]\w*)\s*\(`)

// exported: the callable (upper-case) Functions of a source, Initialize included.
func gcExported(t *testing.T, rel string) []string {
	b, err := os.ReadFile("../gametheory/contracts/" + rel)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range gcFuncRx.FindAllStringSubmatch(string(b), -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	sort.Strings(out)
	return out
}

var gcTok = crypto.Hash{0x58, 0x34, 0xc0, 0x01}

// ---------------------------------------------------------------- scenarios (each in a fresh world)

func gcAudit(c *gcCensus) {
	t := c.t
	w := gtNew(t, "owner", "a1", "a2", "a3", "x")
	w.at(100)
	sc, L := c.install(w, "gt_audit.bas", "owner")
	c.must(w, sc, L, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", 8))
	c.must(w, sc, L, "SetFees", "owner", 0, nil, gtU("efee", 1))
	c.must(w, sc, L, "Freeze", "owner", 0, nil)
	good := apAns("good")
	round := func(h uint64, enter []string, sponsor, reveal bool) uint64 {
		w.at(h)
		a := w.readU(sc, "na")
		c.must(w, sc, L, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 50), gtU("upto", 99),
			gtS("commit", apSponsorCommit(good, a, "pepper")))
		ef := w.readU(sc, fmt.Sprintf("a%d_efee", a))
		for _, n := range enter {
			c.must(w, sc, L, "Enter", n, apBond+ef, nil, gtU("a", a), gtS("commit", apAuditorCommit(good, a, "s-"+n, w.gtAuditAddr(n))))
		}
		w.at(h + 21)
		if sponsor {
			c.must(w, sc, L, "RevealSponsor", "owner", 0, nil, gtU("a", a), gtS("answer", good), gtS("salt", "pepper"))
		}
		w.at(h + 41)
		if reveal {
			for j, n := range enter {
				c.must(w, sc, L, "Reveal", n, 0, nil, gtU("a", a), gtU("j", uint64(j)), gtS("answer", good), gtS("salt", "s-"+n))
			}
		}
		w.at(h + 61)
		c.must(w, sc, L, "Settle", "x", 0, nil, gtU("a", a))
		return a
	}
	a0 := round(200, []string{"a1", "a2", "a3"}, true, true)
	for j, n := range []string{"a1", "a2", "a3"} {
		c.must(w, sc, L, "Withdraw", n, 0, nil, gtU("a", a0), gtU("j", uint64(j)))
	}
	a1 := round(400, nil, false, false) // nobody revealed: path 0, the bounty is the sponsor's to Reclaim
	c.must(w, sc, L, "Reclaim", "owner", 0, nil, gtU("a", a1))
	w.at(600)
	gcSweep(c, w, sc, L, "scidhex", "amount", "owner", func(tok map[crypto.Hash]uint64) error {
		return w.call(sc, "Post", "owner", apFund, tok, gtU("task", 1), gtU("from", 50), gtU("upto", 99),
			gtS("commit", apSponsorCommit(good, w.readU(sc, "na"), "pepper")))
	})
}

// gcSweep: park a foreign asset in the contract with `deposit` (a call the scenario knows succeeds; a REVERTED call
// carrying an asset panics in the Simulator's refund, dvm/simulator.go ErrorRevert), then SweepAsset it as the owner.
func gcSweep(c *gcCensus, w *gtWorld, sc crypto.Hash, L, an, mn, owner string, deposit func(map[crypto.Hash]uint64) error) {
	if err := deposit(map[crypto.Hash]uint64{gcTok: 77}); err != nil || w.held(sc, gcTok) == 0 {
		c.failed[L+":SweepAsset"] = fmt.Sprintf("the asset deposit did not land: %v", err)
		return
	}
	x := hex.EncodeToString(gcTok[:])
	if err := c.call(w, sc, L, "SweepAsset", owner, 0, nil, gtS(an, x), gtU(mn, w.held(sc, gcTok))); err != nil {
		c.t.Logf("census: %s SweepAsset: %v", L, err)
	}
}

func gcAttest(c *gcCensus) {
	t := c.t
	w := gtNew(t, "owner", "miner", "chal", "other", "j1", "j2", "j3", "x")
	w.at(100)
	sc, L := c.install(w, "gt_attest.bas", "owner")
	c.must(w, sc, L, "SetParams", "owner", 0, nil, gtU("bond", gtBond), gtU("reward", 100), gtU("window", at3Window),
		gtU("commitw", at3Commitw), gtU("revealw", at3Revealw), gtU("maxmb", 10), gtU("slash", 10), gtU("minstake", 100000))
	c.must(w, sc, L, "Freeze", "owner", 0, nil)
	for _, j := range []string{"j1", "j2", "j3"} {
		c.must(w, sc, L, "Stake", j, 900000, nil)
	}
	b := 3 * gtBond
	type vt struct {
		n    string
		v    uint64
		show bool
	}
	dispute := func(i, h uint64, votes []vt) {
		w.at(h + at3Window + at3Commitw + 1)
		for _, x := range votes {
			if x.show {
				c.must(w, sc, L, "RevealVote", x.n, 0, nil, gtU("i", i), gtU("vote", x.v), gtS("salt", "s"+x.n))
			}
		}
		w.at(h + at3Window + at3Commitw + at3Revealw + 1)
		c.must(w, sc, L, "Finalize", "owner", 0, nil, gtU("i", i))
	}
	commit := func(i uint64, x vt) {
		c.must(w, sc, L, "CommitVote", x.n, 0, nil, gtU("i", i), gtS("h", gtCommitVote(i, x.v, "s"+x.n, w.gtAuditAddr(x.n))))
	}
	// claim 0: upheld (j1, j2 vote 1); claim 1: a tie (j3 unrevealed) so the claimant may ReClaim
	w.at(1000)
	c.must(w, sc, L, "Claim", "miner", b, nil, gtU("from", 995), gtU("upto", 997), gtU("k", 3))
	c.must(w, sc, L, "Challenge", "chal", b, nil, gtU("i", 0))
	v0 := []vt{{"j1", 1, true}, {"j2", 1, true}, {"j3", 0, true}}
	for _, x := range v0 {
		commit(0, x)
	}
	dispute(0, 1000, v0)
	c.must(w, sc, L, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	c.must(w, sc, L, "ClaimJuror", "j2", 0, nil, gtU("i", 0)) // j3's slot stays for ClaimJurorFor after the late bound
	w.at(2000)
	c.must(w, sc, L, "Claim", "miner", b, nil, gtU("from", 1995), gtU("upto", 1997), gtU("k", 3))
	c.must(w, sc, L, "Challenge", "chal", b, nil, gtU("i", 1))
	v1 := []vt{{"j1", 0, true}, {"j2", 1, true}}
	for _, x := range v1 {
		commit(1, x)
	}
	dispute(1, 2000, v1)
	w.at(1000 + at3Window + at3Commitw + 11*at3Revealw + 1) // ClaimJurorFor: after h + window + commitw + 11 revealw
	if w.s.height < 2402 {
		w.at(2402)
	}
	for k := uint64(0); k < 3; k++ { // juror slot k of claim 0, claimed by anyone for its juror (j3's is unclaimed)
		if c.call(w, sc, L, "ClaimJurorFor", "x", 0, nil, gtU("i", 0), gtU("k", k)) == nil {
			break
		}
	}
	if st := w.readU(sc, "c1s"); st == 4 { // a tie: ReClaim pays b + cb (or cb on the escalated branch, gt_attest ReClaim 90 / 200)
		cb := w.readU(sc, "c1cb")
		if err := c.call(w, sc, L, "ReClaim", "miner", w.readU(sc, "c1b")+cb, nil, gtU("i", 1)); err != nil {
			c.call(w, sc, L, "ReClaim", "miner", cb, nil, gtU("i", 1)) //nolint:errcheck // listed as unmeasured if both fail
		}
	} else {
		c.failed[L+":ReClaim"] = fmt.Sprintf("claim 1 status %d, not the tie (4) ReClaim needs", st)
	}
	for _, j := range []string{"j1", "j2"} { // free the stakes claim 1 locked before Unstake
		c.call(w, sc, L, "ClaimJuror", j, 0, nil, gtU("i", 1)) //nolint:errcheck
	}
	c.call(w, sc, L, "Unstake", "j1", 0, nil, gtU("amount", 100000)) //nolint:errcheck
	if tr := w.readU(sc, "treasury"); tr > 0 {
		c.call(w, sc, L, "WithdrawTreasury", "owner", 0, nil, gtU("amount", tr)) //nolint:errcheck
	} else {
		c.failed[L+":WithdrawTreasury"] = "treasury 0 in this scenario"
	}
	gcSweep(c, w, sc, L, "scidhex", "amount", "owner", func(tok map[crypto.Hash]uint64) error {
		return w.call(sc, "Stake", "j2", 100000, tok)
	})
}

func gcPrizeService(c *gcCensus) {
	t := c.t
	w := gtNew(t, "owner", "miner", "sponsor", "p1", "p2", "x")
	w.at(100)
	mat, _ := gtInstallCappedOwner(t, w, "gt_attest.bas", "owner") // the MAT source (not counted here: gcAttest is)
	w.must(mat, "Freeze", "owner", 0, nil)
	// p1 and p2 earn MAT through honest unchallenged claims (final after the window)
	w.at(1000)
	w.must(mat, "Claim", "p1", gtBond, nil, gtU("from", 999), gtU("upto", 999), gtU("k", 1))
	w.must(mat, "Claim", "p2", gtBond, nil, gtU("from", 998), gtU("upto", 998), gtU("k", 1))
	w.at(1000 + at3Window + 1)
	w.must(mat, "Finalize", "x", 0, nil, gtU("i", 0))
	w.must(mat, "Finalize", "x", 0, nil, gtU("i", 1))
	mh := hex.EncodeToString(mat[:])
	matDep := map[crypto.Hash]uint64{mat: 100}

	// gt_prize
	pz, P := c.install(w, "gt_prize.bas", "owner")
	c.must(w, pz, P, "SetParams", "owner", 0, nil, gtU("rbond", 10000), gtU("commitw", 10), gtU("revealw", 10), gtU("maxn", 32), gtU("boost", 100), gtU("minmat", 100))
	c.must(w, pz, P, "SetFees", "owner", 0, nil, gtU("fee", gtPrizeFee), gtU("minp", 1000))
	c.must(w, pz, P, "SetMAT", "owner", 0, nil, gtS("scidhex", mh))
	c.must(w, pz, P, "Freeze", "owner", 0, nil)
	c.call(w, pz, P, "StakeMAT", "p1", 0, matDep) //nolint:errcheck
	c.must(w, pz, P, "Fund", "sponsor", 5000, nil)
	for i, n := range []string{"p1", "p2"} {
		c.must(w, pz, P, "Enter", n, 20000+w.readU(pz, "rbond")+w.readU(pz, "fee"), nil, gtS("commit", apCommitNum(uint64(7+i), "s-"+n, w.gtAuditAddr(n))))
	}
	rs := w.readU(pz, "rs")
	w.at(rs + 11)
	for j, n := range []string{"p1", "p2"} {
		c.must(w, pz, P, "Reveal", n, 0, nil, gtU("j", uint64(j)), gtU("num", uint64(7+j)), gtS("salt", "s-"+n))
	}
	w.at(rs + 21)
	c.must(w, pz, P, "Draw", "x", 0, nil)
	for j, n := range []string{"p1", "p2"} {
		c.call(w, pz, P, "Withdraw", n, 0, nil, gtU("r", 0), gtU("j", uint64(j))) //nolint:errcheck
	}
	c.call(w, pz, P, "UnstakeMAT", "p1", 0, nil, gtU("amount", 100)) //nolint:errcheck
	gcSweep(c, w, pz, P, "scidhex", "amount", "owner", func(tok map[crypto.Hash]uint64) error {
		return w.call(pz, "Fund", "sponsor", 1000, tok)
	})

	// gt_service
	sv, S := c.install(w, "gt_service.bas", "owner")
	c.must(w, sv, S, "SetParams", "owner", 0, nil, gtU("fee", 1000), gtU("rho", 50), gtU("boost", 100), gtU("epoch", 100), gtU("minmat", 100))
	c.must(w, sv, S, "SetMAT", "owner", 0, nil, gtS("scidhex", mh))
	c.must(w, sv, S, "Freeze", "owner", 0, nil)
	c.call(w, sv, S, "StakeMAT", "p2", 0, matDep) //nolint:errcheck
	h0 := (w.s.height/100 + 1) * 100
	w.at(h0 + 1)
	e := h0 / 100
	for _, n := range []string{"p1", "p2"} {
		c.must(w, sv, S, "Commit", n, 1000, nil, gtS("h", sv3H("doc-"+n, w.gtAuditAddr(n), "salt-"+n)))
	}
	c.must(w, sv, S, "Sponsor", "sponsor", 1000, nil)
	w.at(h0 + 3)
	for _, n := range []string{"p1", "p2"} {
		c.must(w, sv, S, "Notarize", n, 0, nil, gtS("doc", "doc-"+n), gtS("salt", "salt-"+n))
	}
	// an epoch sponsored with no commit: RefundSponsor after it ends
	w.at(h0 + 101)
	c.must(w, sv, S, "Sponsor", "sponsor", 1000, nil)
	w.at(h0 + 201)
	c.must(w, sv, S, "ClaimRebate", "p1", 0, nil, gtU("e", e))
	c.call(w, sv, S, "RefundSponsor", "sponsor", 0, nil, gtU("e", e+1)) //nolint:errcheck
	c.call(w, sv, S, "UnstakeMAT", "p2", 0, nil, gtU("amount", 100))    //nolint:errcheck
	w.at(h0 + 100*12 + 4801)                                            // past cend(e): the unclaimed rest of e is swept
	c.call(w, sv, S, "Sweep", "x", 0, nil, gtU("e", e))                 //nolint:errcheck
	if tr := w.readU(sv, "treasury"); tr > 0 {
		c.call(w, sv, S, "WithdrawTreasury", "owner", 0, nil, gtU("amount", tr)) //nolint:errcheck
	}
	gcSweep(c, w, sv, S, "scidhex", "amount", "owner", func(tok map[crypto.Hash]uint64) error {
		return w.call(sv, "Sponsor", "sponsor", 1000, tok)
	})
}

// gtInstallCappedOwner installs a current source for a scenario's plumbing (not counted).
func gtInstallCappedOwner(t *testing.T, w *gtWorld, rel, owner string) (crypto.Hash, error) {
	t.Helper()
	scid, _, _, err := gtInstallCapped(w.s, gtCodeV3(t, rel), w.addr[owner])
	if err != nil {
		t.Fatalf("install %s: %v", rel, err)
	}
	w.owners[scid] = "plumbing:" + rel
	return scid, nil
}

func gcBeacon(c *gcCensus) {
	w := gtNew(c.t, "owner", "alice", "next", "x")
	w.at(1000)
	sc, L := c.install(w, "gt_beacon.bas", "owner")
	c.must(w, sc, L, "Publish", "owner", 0, nil, gtS("k", "pool_scid"), gtS("v", "measured figure"), gtU("from", 10), gtU("upto", 20))
	c.must(w, sc, L, "Subscribe", "alice", 0, nil)
	c.must(w, sc, L, "Unsubscribe", "alice", 0, nil)
	c.must(w, sc, L, "SetHdr", "owner", 0, nil, gtS("d", "a description"), gtS("i", ""))
	c.must(w, sc, L, "Transfer", "owner", 0, nil, gtS("a", w.addr["next"].String()))
	c.must(w, sc, L, "Accept", "next", 0, nil)
	w.must(sc, "Subscribe", "x", 0, map[crypto.Hash]uint64{gcTok: 77})
	x := hex.EncodeToString(gcTok[:])
	c.must(w, sc, L, "SweepAsset", "next", 0, nil, gtS("asset", x), gtU("amt", 77))
}

// gcPoolBlock puts a synthesized block at height h with the given 9 tags (+ the final miniblock), chained to h-1.
func gcPoolBlock(r *p3Run, h uint64, tags []string) {
	tip := make([]byte, 32)
	if pb := r.ch.b[h-1]; pb != nil {
		copy(tip, pb.id[:])
	}
	fin := make([]bool, 10)
	fin[9] = true
	t10 := append(append([]string{}, tags...), make([]string, 10)...)[:10]
	for i := range t10 {
		if t10[i] == "" {
			t10[i] = "0100000000000000"
		}
	}
	r.ch.b[h] = p3Synth(r.t, r.ch.base[0], h, t10, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, fin, tip, 0)
	if h > r.ch.top {
		r.ch.top = h
	}
}

// gcPool drives gt_pool v3 (v4=false, label r34/gt_pool_v3.bas) or v4 through every entrypoint with the vLedger
// model (every call is predicted and checked: vLedger.do fails the test on a mismatch).
func gcPool(c *gcCensus, v4 bool) {
	t := c.t
	names := []string{"m1", "m2", "m3"}
	var r *p3Run
	var r4 *p4Run
	from, rel := "gt_pool.bas", "r34/gt_pool_v3.bas"
	if v4 {
		r4 = p4Start(t, 11, plS, names...)
		r = r4.p3Run
		from, rel = "gt_pool_v4.bas", "r34/gt_pool_v4.bas"
	} else {
		r = p3Start(t, 11, names...)
	}
	L := c.gcLabel(rel)
	r.l.do(true, "SetMcount", "owner", 0, nil, nil, gtU("n", 10)) //nolint:errcheck
	r.register("m1", plFee)
	r.register("m2", plFee)
	if v4 {
		r4.lock4("m1", plS, 2000)
	} else {
		r.lock("m1", plS)
	}
	e := r.H/plLen + 2
	r.fund("sponsor", e, 1000000)
	tg := map[string]string{}
	for _, n := range names {
		tg[n] = r.w.poolTag(n)
	}
	mix := []string{tg["m1"], tg["m1"], tg["m2"], tg["m3"], tg["m3"], tg["m1"], tg["m2"], tg["m1"], tg["m2"]}
	prove := func(h uint64, parent, chunk bool) {
		if v4 {
			r4.prove4("prover", h, parent, false, chunk)
		} else {
			r.prove("prover", h, parent, false, chunk)
		}
	}
	for k, chunk := range []bool{false, true} {
		h := e*plLen + 20 + 60*uint64(k)
		r.at(h)
		gcPoolBlock(r, h-1, mix)
		gcPoolBlock(r, h, mix)
		r.anchor("prover")
		r.at(h + 1)
		prove(h, false, chunk)
		prove(h-1, true, chunk)
	}
	// m3 mined in those blocks before it registered: its Late credit
	r.register("m3", plFee)
	h1 := e*plLen + 20
	if v4 {
		r4.late4("m3", h1)
	} else {
		r.lateCall("m3", h1)
	}
	r.at((e+1)*plLen + plGrace)
	for _, n := range names {
		if v4 {
			r4.claim4(n, e)
		} else {
			r.claim(n, e)
		}
	}
	r.at((e+5)*plLen + plGrace + 1)
	r.rollover("x", e)
	if v4 {
		if r.H < r4.ul[tg["m1"]] {
			r.at(r4.ul[tg["m1"]])
		}
		r4.unlock4("m1")
	} else {
		if m := r.byName["m1"]; r.H < m.since+plLockh {
			r.at(m.since + plLockh)
		}
		r.unlock("m1")
	}
	c.fromWorld(r.w, from, L)
	c.fromWorld(r.w, "proof", L) // Anchor / ProveBlock* / ProveParent* run through gtWorld.runAt (key proof:<entry>)
	// SweepAsset: an asset parked with a Fund, returned by the owner
	w, sc := r.w, r.sc
	cur := w.s.height / plLen
	if err := w.call(sc, "Fund", "x", 100000, map[crypto.Hash]uint64{gcTok: 70}, gtU("e", cur)); err == nil && w.held(sc, gcTok) > 0 {
		c.call(w, sc, L, "SweepAsset", "owner", 0, nil, gtS("asset", hex.EncodeToString(gcTok[:])), gtU("amt", w.held(sc, gcTok))) //nolint:errcheck
	} else {
		c.failed[L+":SweepAsset"] = fmt.Sprintf("the asset Fund was refused: %v", err)
	}
}

// ---------------------------------------------------------------- R34h GT-B58: the LIVE generations
//
// gcLiveFiles are the r34/ generations installed on mainnet by R34 (D-GT-59: attest v4, audit v3.4, prize v3.2,
// service v3.1, beacon v3; pool v4 is gcPool(c, true)). Their gas comes from the suites that prove them: each listed
// test runs as a subtest with gtCallTap set, and every SUCCESSFUL gtWorld.call on an SC whose installed code is
// byte-identical to one of these files (sha256 of the code the simulator holds, so a planted mutant or an older
// generation a PoC installs is never counted) is recorded under that file's version label. Initialize is measured by
// one capped install per file (the chain's SCDATA and cap). Reverted calls are not measured (their gas is not a cost
// the census may claim), and an entrypoint no listed test calls successfully is listed as unmeasured.
var gcLiveFiles = []string{"r34/gt_attest_v4.bas", "r34/gt_audit_v34.bas", "r34/gt_prize_v32.bas", "r34/gt_service_v31.bas", "r34/gt_beacon_v3.bas"}

// gcLiveSuites: the honest-path and invariant suites of each live generation (no PoC of an older source is needed:
// those install other bytes and are filtered by sha).
var gcLiveSuites = []struct {
	name string
	fn   func(*testing.T)
}{
	{"attest_v4/Outcomes", TestR34CAttestV4Outcomes}, {"attest_v4/TieOneToOne", TestR34CAttestV4TieOneToOne},
	{"attest_v4/EscalationKeptOnReject", TestR34CAttestV4EscalationKeptOnReject},
	{"attest_v4/UncappedChallengers", TestR34CAttestV4UncappedChallengers},
	{"attest_v4/R1ChallengerFor", TestR34CAttestV4R1ChallengerFor}, {"attest_v4/R1MinFrom", TestR34CAttestV4R1MinFrom},
	{"attest_v4/R1BurnedAndTreasuryBounded", TestR34CAttestV4R1BurnedAndTreasuryBounded},
	{"audit_v34/SimPreflight", TestR34V34SimPreflight}, {"audit_v34/Random", TestR34V34Random},
	{"audit_v34/PowGateOn", TestR34V34PowGateOn}, {"audit_v34/R1OwnerTransfer", TestR34CAuditR1OwnerTransfer},
	{"audit_v34/R1StrayAsset", TestR34CAuditR1StrayAsset},
	{"prize_v32/SimPreflight", TestR34cPrizeV32SimPreflight}, {"prize_v32/Invariants", TestR34cPrizeV32Invariants},
	{"prize_v32/RefundFund", TestR34cPrizeV32RefundFund}, {"prize_v32/MatBeforeSetMATSweep", TestR34cPrizeV32MatBeforeSetMATSweep},
	{"service_v31/SimPreflight", TestR34cSvcV31SimPreflight}, {"service_v31/Random", TestR34cSvcV31Random},
	{"service_v31/AssetGuards", TestR34cSvcV31AssetGuards},
	{"beacon_v3/Random", TestR34BeaconV3Random}, {"beacon_v3/RABCI2Sweep", TestR34BeaconV3RABCI2Sweep},
	{"beacon_v3/RABCI3Cancel", TestR34BeaconV3RABCI3Cancel},
	{"attest_v4/R1OwnMatRefused", TestR34CAttestV4R1OwnMatRefused}, {"attest_v4/R4RefutedChecks", TestR34DAttestV4R4RefutedChecks},
	{"audit_v34/R1SetWorkBound", TestR34CAuditR1SetWorkBound},
	{"prize_v32/Aud3StakeNoLockWithoutEnter", TestR34dAud3PrizeStakeNoLockWithoutEnter},
	// gt_pool v4: the entrypoints the R34 revision added (staged proofs, make-whole escrow) and the SweepAsset recipient
	{"pool_v4/MakeWholeEscrow", TestR34PoolV4MakeWholeEscrow}, {"pool_v4/AP103DropStage", TestR34PoolV4AP103DropStage},
	{"pool_v4/RA101ShiftedParse", TestR34PoolV4RA101ShiftedParse}, {"pool_v4/AP203EscrowHeldForTag", TestR34PoolV4AP203EscrowHeldForTag},
	{"pool_v4/RA105SweepRecipient", TestR34PoolV4RA105SweepRecipient},
}

// gcTapOnly: generations whose Initialize the census measures elsewhere (gcPool) but whose suites the tap also reads.
var gcTapOnly = []string{"r34/gt_pool_v4.bas"}

func gcLive(c *gcCensus) {
	t := c.t
	bySha := map[string]string{} // full sha256 hex of the source -> version label
	for _, rel := range gcLiveFiles {
		L := c.gcLabel(rel)
		b, _ := os.ReadFile("../gametheory/contracts/" + rel)
		h := sha256.Sum256(b)
		bySha[hex.EncodeToString(h[:])] = L
		w := gtNew(t, "owner")
		_, gc, gs, err := gtInstallCapped(w.s, string(b), w.addr["owner"])
		if err != nil {
			t.Fatalf("census install %s: %v", rel, err)
		}
		c.note(L+":Initialize", gc, gs)
	}
	for _, rel := range gcTapOnly {
		b, _ := os.ReadFile("../gametheory/contracts/" + rel)
		h := sha256.Sum256(b)
		bySha[hex.EncodeToString(h[:])] = c.gcLabel(rel)
	}
	var mu sync.Mutex
	label := map[crypto.Hash]string{} // scid -> version label ("" = not a live generation)
	gtCallTapSet(func(w *gtWorld, scid crypto.Hash, entry string, gc, gs uint64, err error) {
		mu.Lock()
		defer mu.Unlock()
		L, ok := label[scid]
		if !ok {
			if v, found := LoadSCValue(w.data(scid), scid, SC_Code_Key(scid)); found && v.Type == String {
				h := sha256.Sum256([]byte(v.ValueString))
				L = bySha[hex.EncodeToString(h[:])]
			}
			label[scid] = L
		}
		if L == "" {
			return
		}
		k := L + ":" + entry
		if err != nil {
			if _, done := c.gas[k]; !done {
				c.failed[k] = "every call in the listed suites reverted: " + err.Error()
			}
			return
		}
		c.note(k, gc, gs)
	})
	defer gtCallTapSet(nil)
	// the suites run here for their gas only: none of them may write its own record a second time or read a planted
	// source (t.Setenv restores every value when this test ends)
	for _, k := range []string{"GT_ATTEST_V4_SRC", "GT_GAS_OUT", "GT_PRIZE_V32_PREFLIGHT_OUT", "GT_SERVICE_V31_PREFLIGHT_OUT",
		"GT_SPONSOR_PREFLIGHT_OUT", "GT_TAGVEC_OUT", "GT_V34_PREFLIGHT_OUT", "GT_V4_PREFLIGHT_OUT", "GT_WATCH_DRILL_OUT"} {
		t.Setenv(k, "")
	}
	for _, s := range gcLiveSuites {
		if !t.Run("live/"+s.name, s.fn) {
			t.Fatalf("census suite %s failed: its gas is not a measurement", s.name)
		}
	}
}

func TestR34GasCensusVersioned(t *testing.T) {
	c := gcNew(t)
	gcAudit(c)
	gcAttest(c)
	gcPrizeService(c)
	gcBeacon(c)
	gcPool(c, false)
	gcPool(c, true)
	gcLive(c)
	files := append([]string{"gt_attest.bas", "gt_audit.bas", "gt_prize.bas", "gt_service.bas", "gt_beacon.bas", "r34/gt_pool_v3.bas", "r34/gt_pool_v4.bas"}, gcLiveFiles...)
	unmeasured := map[string][]string{}
	total, got := 0, 0
	for _, f := range files {
		L := f + "#" + c.versions[f]
		if c.versions[f] == "" {
			t.Fatalf("census: %s was never installed", f)
		}
		ex := map[string]bool{}
		for _, fn := range gcExported(t, f) {
			ex[fn] = true
			total++
			if _, ok := c.gas[L+":"+fn]; ok {
				got++
			} else {
				why := c.failed[L+":"+fn]
				if why == "" {
					why = "not driven by the census scenario"
				}
				unmeasured[L] = append(unmeasured[L], fn+": "+why)
			}
		}
		if _, ok := c.gas[L+":Initialize"]; !ok {
			t.Fatalf("census: %s Initialize not measured", L)
		}
		for k := range c.gas {
			if strings.HasPrefix(k, L+":") && !ex[strings.TrimPrefix(k, L+":")] {
				t.Fatalf("census: %s is not an exported Function of %s (a removed entrypoint must not stay in the census)", k, f)
			}
		}
	}
	for k := range c.gas {
		if !strings.Contains(k, "#") {
			t.Fatalf("census: unversioned key %s", k)
		}
	}
	out := map[string]interface{}{"record": "r34 GT-B58 versioned DVM gas census (dvm/r34_gas_census_v3_test.go TestR34GasCensusVersioned)",
		"versions": c.versions, "gas": c.gas, "unmeasured": unmeasured, "measured": got, "exported": total,
		"note": "key = file#sha12:entry; value = [max compute gas, max storage gas, successful calls]; fresh each run, no merge"}
	b, _ := json.MarshalIndent(out, "", " ")
	if p := os.Getenv("GT_GAS_CENSUS_V3_OUT"); p != "" {
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("versioned gas census: %d/%d exported entrypoints measured over %d versions; unmeasured %v", got, total, len(c.versions), unmeasured)
}
