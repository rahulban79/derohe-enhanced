package dvm

// R34 closure GT-B48 (D-21 NON-CONSENSUS: contract sources and tests only; no DVM semantics, gas table or chain code is
// changed). gt_prize v3.1 residuals, each as a PoC against the LIVE source gametheory/contracts/gt_prize.bas (the
// mainnet code, byte-identical, never edited) and a regression against v3.2, gametheory/contracts/r34/gt_prize_v32.bas
// (a NEW contract, new SCID; design notes in gametheory/contracts/r34/gt_prize_v32.md):
//   RA2-L1 / RA-4  SetParams minmat unbounded; with minmat 0 an unstaked address keeps the boost  -> minmat in 1..10^12
//   RA2-L2 / P1    the Draw cap makes a withhold / a full fill net exactly 0                       -> paid <= cap - 1
//   RA-2           the Draw caller (and the Freeze caller) can Enter in that same block            -> rs = height + dly
//   RA2-I1         censoring producer / whale dominance                                            -> stated, bounded
//   RA2-I2 a       a salt too long to reveal                                                       -> stated, bounded
//   RA2-I2 b       sponsor funds unrecoverable                                                     -> RefundFund (no-reveal round)
//   RA2-I2 c       MAT sent before SetMAT unsweepable                                              -> SweepAsset before Freeze
// Independent audit round 1 (AUD1-P1..P3, dvm/r34c_audit_prizesvc_r1_test.go): Fund needs Freeze and the commit phase.
// Helpers are prefixed pzc (prize closure) so they cannot collide with other R34 workstreams' helpers.

import (
	"encoding/hex"
	"encoding/json"
	mrand "math/rand"
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

const (
	pzcLive = "gt_prize.bas"         // the mainnet v3.1 source
	pzcV32  = "r34/gt_prize_v32.bas" // v3.2
	pzcRB   = uint64(10000)          // Initialize rbond
	pzcFee  = gtPrizeFee             // Initialize fee 1000
)

// pzcReady: owner installs file at 100; an R33 gt_attest is the MAT token and every holder gets 100 MAT (claim at 100,
// final at 121); SetMAT; the world stands at 121, NOT frozen.
func pzcReady(t *testing.T, file string, holders []string, names ...string) (*gtWorld, crypto.Hash, crypto.Hash) {
	t.Helper()
	w := gtNew(t, append([]string{"owner", "sponsor", "x"}, names...)...)
	w.at(100)
	mat := w.install("gt_attest.bas", "owner")
	w.must(mat, "Freeze", "owner", 0, nil)
	for _, h := range holders {
		w.must(mat, "Claim", h, gtBond, nil, gtU("from", 90), gtU("upto", 99), gtU("k", 1))
	}
	pz := w.apInstall(file, "owner")
	w.at(121)
	for i := range holders {
		w.must(mat, "Finalize", "x", 0, nil, gtU("i", uint64(i)))
	}
	w.must(pz, "SetMAT", "owner", 0, nil, gtS("scidhex", hex.EncodeToString(mat[:])))
	return w, mat, pz
}

// pzcEnd: the first block in which Draw is accepted for a round opened at rs, from the STORED windows (Draw 50:
// BLOCK_HEIGHT() > rs + commitw + revealw). R34d AUD4-P2: the v3.2 default revealw is 20 (was 10), the live v3.1 keeps 10.
func (w *gtWorld) pzcEnd(pz crypto.Hash, rs uint64) uint64 {
	return rs + w.readU(pz, "commitw") + w.readU(pz, "revealw") + 1
}

func pzcParams(rbond, cw, rw, maxn, boost, minmat uint64) []rpc.Argument {
	return []rpc.Argument{gtU("rbond", rbond), gtU("commitw", cw), gtU("revealw", rw), gtU("maxn", maxn), gtU("boost", boost), gtU("minmat", minmat)}
}

// pzcLiab: what v3.2 owes = burned + the current round's prize + every refundable no-reveal fund (rf<r>) + every
// entry not withdrawn (before its Draw: principal + bond; after: principal, + bond if revealed). On the live source
// there is no rf<r>, so this is apPrizeLiab.
func pzcLiab(w *gtWorld, pz crypto.Hash) uint64 {
	l := apPrizeLiab(w, pz)
	rd := w.readU(pz, "rd")
	for r := uint64(0); r < rd; r++ {
		if v, ok := w.vOptU(pz, "rf"+apU(r)); ok {
			l += v
		}
	}
	return l
}

func (w *gtWorld) pzcConserve(pz crypto.Hash, what string) {
	w.t.Helper()
	if held, liab := w.held(pz, crypto.ZEROHASH), pzcLiab(w, pz); held != liab {
		w.t.Fatalf("gt_prize conservation (%s): SC holds %d, liability %d", what, held, liab)
	}
}

// pzcWithhold: the RA-1 coalition sequence on a frozen instance with the prize funded in the round itself (no carry,
// so the v3.2 no-reveal refund plays no part): owner (j0, n 0) and o2 (j1, n 2000) vs honest h (j2, n 500); all-reveal
// picks h (2500 % 3000 -> j2), o2 withholding picks the owner (500 % 2000 -> j0). Returns the coalition's deviation
// gain = (its net when o2 withholds) - (its net when everyone reveals), from the balances the SC actually paid.
func pzcWithhold(t *testing.T, w *gtWorld, pz crypto.Hash) (gain int64, paid uint64) {
	t.Helper()
	rs := w.readU(pz, "rs")
	w.at(rs)
	w.must(pz, "Fund", "sponsor", 50000, nil)
	w.apPEnter(pz, "owner", 1000, 0)
	w.apPEnter(pz, "o2", 1000, 2000)
	w.apPEnter(pz, "h", 1000, 500)
	w.at(rs + 11)
	w.apPReveal(pz, "h", 2, 500)
	w.apPReveal(pz, "owner", 0, 0) // o2 withholds
	w.at(w.pzcEnd(pz, rs))
	w.must(pz, "Draw", "sponsor", 0, nil)
	if w.readU(pz, "win0") != 0 {
		t.Fatalf("scenario: the withhold must pick the owner, picked %d", w.readU(pz, "win0"))
	}
	paid = w.readU(pz, "paid0")
	w.must(pz, "Withdraw", "owner", 0, nil, gtU("r", 0), gtU("j", 0))
	w.must(pz, "Withdraw", "o2", 0, nil, gtU("r", 0), gtU("j", 1))
	w.must(pz, "Withdraw", "h", 0, nil, gtU("r", 0), gtU("j", 2))
	rb, fee := w.readU(pz, "rbond"), w.readU(pz, "fee")
	w.deroIs("owner", 1000+rb+paid)
	w.deroIs("o2", 1000) // the bond is burned
	w.deroIs("h", 1000+rb)
	in := int64(2 * (1000 + rb + fee))
	net := int64(1000+rb+paid+1000) - in
	honest := int64(2*(1000+rb)) - in // all reveal: h wins, the coalition gets principals and bonds back
	w.pzcConserve(pz, "after the withhold round")
	return net - honest, paid
}

// pzcFill: 32 Sybils fill round 0 (fee 100, so maxn * fee = 3,200 < rbond) with a prize of 50,000; all reveal.
// Returns the fill's net = everything the SC paid the Sybils - everything they put in.
func pzcFill(t *testing.T, w *gtWorld, pz crypto.Hash, sy []string) (net int64, paid uint64) {
	t.Helper()
	rs := w.readU(pz, "rs")
	w.at(rs)
	w.must(pz, "Fund", "sponsor", 50000, nil)
	rb, fee, minp, maxn := w.readU(pz, "rbond"), w.readU(pz, "fee"), w.readU(pz, "minp"), w.readU(pz, "maxn")
	for i, n := range sy {
		w.apPEnter(pz, n, minp, uint64(i))
	}
	w.mustFail(pz, "Enter", "h", 50000+rb+fee, nil, "round full", gtS("commit", apCommitNum(7, "s-h", w.gtAuditAddr("h"))))
	w.at(rs + 11)
	for i, n := range sy {
		w.apPReveal(pz, n, uint64(i), uint64(i))
	}
	w.at(w.pzcEnd(pz, rs))
	w.must(pz, "Draw", "sponsor", 0, nil)
	paid = w.readU(pz, "paid0")
	var out uint64
	for i, n := range sy {
		w.must(pz, "Withdraw", n, 0, nil, gtU("r", 0), gtU("j", uint64(i)))
		out += minp + rb
	}
	out += paid
	w.deroIs(sy[w.readU(pz, "win0")], minp+rb+paid)
	w.pzcConserve(pz, "after the fill")
	return int64(out) - int64(maxn*(minp+rb+fee)), paid
}

// ---------------------------------------------------------------- RA2-L1 / RA-4: minmat

// PoC (live v3.1, CONFIRMED): SetParams accepts minmat 0 (gt_prize.bas:86 stores it unchecked); b stakes 30 MAT, unstakes
// all of it after round 0, and its round-1 entry is still weighted principal * (100 + boost) / 100 = 2x with 0 MAT
// staked, because "ms"+b EXISTS with 0 >= minmat 0 (gt_prize.bas Enter 140-160).
func TestR34cPrizeV31MinmatZeroStaleBoostPoC(t *testing.T) {
	w, mat, pz := pzcReady(t, pzcLive, []string{"b"}, "b")
	w.must(pz, "SetParams", "owner", 0, nil, pzcParams(pzcRB, 10, 10, 32, 100, 0)...)
	w.must(pz, "Freeze", "owner", 0, nil)
	w.must(pz, "StakeMAT", "b", 0, map[crypto.Hash]uint64{mat: 30})
	rs := w.readU(pz, "rs")
	w.at(w.pzcEnd(pz, rs))
	w.must(pz, "Draw", "x", 0, nil) // round 0 empty -> rd 1, so b may unstake (rd > ml 0)
	w.must(pz, "UnstakeMAT", "b", 0, nil, gtU("amount", 30))
	if w.readU(pz, "ms"+w.raw("b")) != 0 || w.held(pz, mat) != 0 {
		t.Fatalf("unstake: ms %d held %d", w.readU(pz, "ms"+w.raw("b")), w.held(pz, mat))
	}
	w.at(w.readU(pz, "rs"))
	w.apPEnter(pz, "b", 1000, 1)
	if got := w.readU(pz, "t1_0"); got != 2000 {
		t.Fatalf("PoC not reproduced: weight %d, want the stale boost 2000", got)
	}
	t.Logf("RA2-L1 CONFIRMED on the live source: minmat 0 accepted; 0 MAT staked, entry weight 2000 for principal 1000")
}

// Regression (v3.2): minmat must be in 1..10^12; the same sequence with the smallest minmat (1) weighs the entry with 0
// MAT staked as its plain principal, and a stake >= minmat still boosts.
func TestR34cPrizeV32MinmatBounded(t *testing.T) {
	w, mat, pz := pzcReady(t, pzcV32, []string{"b", "c"}, "b", "c")
	w.mustFail(pz, "SetParams", "owner", 0, nil, "RA2-L1: minmat 0", pzcParams(pzcRB, 10, 20, 32, 100, 0)...)
	w.mustFail(pz, "SetParams", "owner", 0, nil, "minmat above 10^12", pzcParams(pzcRB, 10, 20, 32, 100, 1000000000001)...)
	w.must(pz, "SetParams", "owner", 0, nil, pzcParams(pzcRB, 10, 20, 32, 100, 1)...)
	w.must(pz, "Freeze", "owner", 0, nil)
	w.must(pz, "StakeMAT", "b", 0, map[crypto.Hash]uint64{mat: 30})
	w.must(pz, "StakeMAT", "c", 0, map[crypto.Hash]uint64{mat: 1})
	rs := w.readU(pz, "rs")
	w.at(w.pzcEnd(pz, rs))
	w.must(pz, "Draw", "x", 0, nil)
	w.must(pz, "UnstakeMAT", "b", 0, nil, gtU("amount", 30))
	w.at(w.readU(pz, "rs"))
	w.apPEnter(pz, "b", 1000, 1)
	w.apPEnter(pz, "c", 1000, 2)
	if b, c := w.readU(pz, "t1_0"), w.readU(pz, "t1_1"); b != 1000 || c != 2000 {
		t.Fatalf("weights: unstaked b %d (want 1000), c with 1 MAT >= minmat 1: %d (want 2000)", b, c)
	}
	w.pzcConserve(pz, "after the entries")
	t.Logf("RA2-L1 FIXED in v3.2: minmat 0 and 10^12+1 refused; 0 MAT staked weighs 1000, 1 MAT (= minmat) weighs 2000")
}

// ---------------------------------------------------------------- RA2-L2 / P1: strict cap

// PoC (live v3.1, CONFIRMED): paid = MIN(prize, rbond, maxn * fee) (gt_prize.bas:249). With a prize >= rbond the owner
// coalition's withhold redirects the honest winner's prize at a deviation gain of exactly 0 (cost rbond burned = paid),
// and with fee 100 (maxn * fee = 3,200 <= rbond) a full Sybil fill nets exactly 0: redirecting is free, not costly.
func TestR34cPrizeV31CapNetZeroPoC(t *testing.T) {
	w, _, pz := pzcReady(t, pzcLive, nil, "o2", "h")
	w.must(pz, "Freeze", "owner", 0, nil)
	gain, paid := pzcWithhold(t, w, pz)
	if gain != 0 || paid != pzcRB {
		t.Fatalf("PoC not reproduced: deviation gain %+d paid %d", gain, paid)
	}
	sy := r33Names("s", 32)
	w2, _, pz2 := pzcReady(t, pzcLive, nil, append(sy, "h")...)
	w2.must(pz2, "SetFees", "owner", 0, nil, gtU("fee", 100), gtU("minp", 1000))
	w2.must(pz2, "Freeze", "owner", 0, nil)
	net, paid2 := pzcFill(t, w2, pz2, sy)
	if net != 0 || paid2 != 3200 {
		t.Fatalf("PoC not reproduced: fill net %+d paid %d", net, paid2)
	}
	t.Logf("RA2-L2 CONFIRMED on the live source: withhold deviation gain %+d (paid %d = rbond); full fill net %+d (paid %d = maxn*fee)", gain, paid, net, paid2)
}

// Regression (v3.2): paid = MIN(prize, MIN(rbond, maxn * fee) - 1) and Freeze needs MIN(rbond, maxn * fee) >= 2 (so the
// cap stays >= 1 and a funded prize still drains). The same withhold now loses 1 atomic, the same fill loses 1.
func TestR34cPrizeV32CapStrict(t *testing.T) {
	w, _, pz := pzcReady(t, pzcV32, nil, "o2", "h")
	w.must(pz, "Freeze", "owner", 0, nil)
	gain, paid := pzcWithhold(t, w, pz)
	if gain >= 0 || gain != -1 || paid != pzcRB-1 {
		t.Fatalf("withhold deviation gain %+d paid %d: want -1 and rbond - 1", gain, paid)
	}
	sy := r33Names("s", 32)
	w2, _, pz2 := pzcReady(t, pzcV32, nil, append(sy, "h")...)
	w2.must(pz2, "SetFees", "owner", 0, nil, gtU("fee", 100), gtU("minp", 1000))
	w2.must(pz2, "Freeze", "owner", 0, nil)
	net, paid2 := pzcFill(t, w2, pz2, sy)
	if net >= 0 || net != -1 || paid2 != 3199 {
		t.Fatalf("fill net %+d paid %d: want -1 and maxn*fee - 1", net, paid2)
	}
	// Freeze guard: a cap below 2 would make the strict cap 0 (nothing ever paid)
	for _, c := range []struct {
		rbond, maxn, fee uint64
		ok               bool
	}{{1, 32, 1000, false}, {10000, 1, 1, false}, {2, 1, 2, true}, {10000, 2, 1, true}} {
		w3, _, pz3 := pzcReady(t, pzcV32, nil)
		w3.must(pz3, "SetParams", "owner", 0, nil, pzcParams(c.rbond, 10, 20, c.maxn, 100, 100)...)
		w3.must(pz3, "SetFees", "owner", 0, nil, gtU("fee", c.fee), gtU("minp", 1000))
		if err := w3.call(pz3, "Freeze", "owner", 0, nil); (err == nil) != c.ok {
			t.Fatalf("Freeze with rbond %d maxn %d fee %d: err %v, want ok=%v", c.rbond, c.maxn, c.fee, err, c.ok)
		}
		if c.ok { // the smallest legal cap pays 1 per round and drains a 3-atomic prize in 3 rounds
			w3.must(pz3, "Fund", "sponsor", 3, nil)
			for k := uint64(0); k < 3; k++ {
				rs := w3.readU(pz3, "rs")
				w3.at(rs)
				w3.apPEnter(pz3, "x", 1000, k)
				w3.at(rs + 11)
				w3.apPReveal(pz3, "x", 0, k)
				w3.at(w3.pzcEnd(pz3, rs))
				w3.must(pz3, "Draw", "sponsor", 0, nil)
				if p := w3.readU(pz3, "paid"+apU(k)); p != 1 {
					t.Fatalf("cap 2: round %d paid %d, want 1", k, p)
				}
				w3.must(pz3, "Withdraw", "x", 0, nil, gtU("r", k), gtU("j", 0))
			}
			if w3.readU(pz3, "prize3") != 0 {
				t.Fatalf("cap 2: prize not drained")
			}
			w3.pzcConserve(pz3, "cap-2 drain")
		}
	}
	t.Logf("RA2-L2 FIXED in v3.2: withhold deviation gain %+d (paid %d), fill net %+d (paid %d); Freeze refuses MIN(rbond, maxn*fee) < 2", gain, paid, net, paid2)
}

// ---------------------------------------------------------------- RA-2: entry delay after Draw / Freeze

// PoC (live v3.1, CONFIRMED, no gain): the commit phase starts AT the Draw block (gt_prize.bas Draw 420 rs = height,
// Enter 60 has no lower bound), so the caller of Draw (and of Freeze) can place Enters in that same block, before any
// other entrant has seen the round open; with a fill this excludes everyone else for one round.
func TestR34cPrizeV31DrawCallerFirstPoC(t *testing.T) {
	w, _, pz := pzcReady(t, pzcLive, nil, "d")
	w.must(pz, "Freeze", "owner", 0, nil)
	w.apPEnter(pz, "owner", 1000, 1) // the Freeze block itself
	rs := w.readU(pz, "rs")
	w.at(w.pzcEnd(pz, rs))
	w.must(pz, "Draw", "d", 0, nil)
	if w.readU(pz, "rs") != rs+21 {
		t.Fatalf("rs %d", w.readU(pz, "rs"))
	}
	w.apPEnter(pz, "d", 1000, 2) // the Draw block itself
	if w.readU(pz, "n1") != 1 || w.read(pz, "p1_0") != w.raw("d") {
		t.Fatalf("PoC not reproduced")
	}
	t.Logf("RA-2 CONFIRMED on the live source: Enter accepted in the Freeze block (%d) and in the Draw block (%d)", rs, rs+21)
}

// Regression (v3.2): Freeze and Draw set rs = height + dly (dly default 1, SetDelay 0..1000 before Freeze), and Enter
// needs height >= rs, so nobody enters in the block that opens the round; dly 0 is the v3.1 behaviour.
func TestR34cPrizeV32EnterDelay(t *testing.T) {
	w, _, pz := pzcReady(t, pzcV32, nil, "d")
	if w.readU(pz, "dly") != 1 || w.readU(pz, "ver") != 32 {
		t.Fatalf("defaults: dly %d ver %d", w.readU(pz, "dly"), w.readU(pz, "ver"))
	}
	w.mustFail(pz, "SetDelay", "x", 0, nil, "owner only", gtU("dly", 3))
	w.mustFail(pz, "SetDelay", "owner", 0, nil, "above 1000", gtU("dly", 1001))
	w.noDep(pz, "SetDelay", "owner", gtU("dly", 3))
	fh := w.s.height
	w.must(pz, "Freeze", "owner", 0, nil)
	w.mustFail(pz, "SetDelay", "owner", 0, nil, "frozen", gtU("dly", 1))
	rs := w.readU(pz, "rs")
	if rs != fh+3 {
		t.Fatalf("rs %d, want the Freeze height %d + 3", rs, fh)
	}
	w.mustFail(pz, "Enter", "owner", 1000+pzcRB+pzcFee, nil, "RA-2: the Freeze block", gtS("commit", apCommitNum(1, "s-owner", w.gtAuditAddr("owner"))))
	w.at(rs - 1)
	w.mustFail(pz, "Enter", "owner", 1000+pzcRB+pzcFee, nil, "RA-2: before rs", gtS("commit", apCommitNum(1, "s-owner", w.gtAuditAddr("owner"))))
	w.at(rs)
	w.apPEnter(pz, "owner", 1000, 1)
	w.at(rs + 10)
	w.apPEnter(pz, "x", 1000, 5) // the last commit block is unchanged: rs + commitw
	w.at(rs + 11)
	w.apPReveal(pz, "owner", 0, 1)
	w.apPReveal(pz, "x", 1, 5)
	end := w.pzcEnd(pz, rs) // rs + 10 + 20 + 1 since AUD4-P2 (default revealw 20)
	w.at(end - 1)
	w.mustFail(pz, "Draw", "d", 0, nil, "reveal phase")
	w.at(end)
	w.must(pz, "Draw", "d", 0, nil)
	if w.readU(pz, "rs") != end+3 {
		t.Fatalf("after Draw rs %d", w.readU(pz, "rs"))
	}
	w.mustFail(pz, "Enter", "d", 1000+pzcRB+pzcFee, nil, "RA-2: the Draw block", gtS("commit", apCommitNum(2, "s-d", w.gtAuditAddr("d"))))
	w.at(end + 3)
	w.apPEnter(pz, "d", 1000, 2)
	w.pzcConserve(pz, "after the delayed entries")
	// dly 0 restores the v3.1 timing
	w2, _, pz2 := pzcReady(t, pzcV32, nil)
	w2.must(pz2, "SetDelay", "owner", 0, nil, gtU("dly", 0))
	w2.must(pz2, "Freeze", "owner", 0, nil)
	w2.apPEnter(pz2, "owner", 1000, 1)
	t.Logf("RA-2 FIXED in v3.2: rs = Freeze/Draw height + dly; Enters in the opening block refused; dly 0 = v3.1")
}

// ---------------------------------------------------------------- RA2-I1: stated, damage bounded

// Stated residual (v3.2): a block producer that censors an honest reveal redirects the draw. Bound checked here: the
// censoring coalition gains at most the paid prize, which v3.2 caps at MIN(rbond, maxn * fee) - 1; the censored
// entrant loses exactly its bond (burned, nobody receives it) and gets its principal back. Whale dominance: an entry's
// win chance is its weight share, and every entrant, winner or not, gets principal + bond back (loss = the fee).
func TestR34cPrizeV32StatedCensorWhaleBound(t *testing.T) {
	w, _, pz := pzcReady(t, pzcV32, nil, "c", "h", "s1", "s2")
	w.must(pz, "Freeze", "owner", 0, nil)
	rs := w.readU(pz, "rs")
	w.at(rs)
	w.must(pz, "Fund", "sponsor", 1000000, nil)
	w.apPEnter(pz, "c", 1000, 7)
	w.apPEnter(pz, "h", 1000, 1000)
	w.at(rs + 11)
	w.apPReveal(pz, "c", 0, 7) // h's reveal is censored: never mined
	w.at(w.pzcEnd(pz, rs))
	w.must(pz, "Draw", "sponsor", 0, nil)
	paid := w.readU(pz, "paid0")
	capv := vMin(w.readU(pz, "rbond"), w.readU(pz, "maxn")*w.readU(pz, "fee")) - 1
	if w.readU(pz, "win0") != 0 || paid != capv || paid >= w.readU(pz, "rbond") {
		t.Fatalf("censor: win %d paid %d cap %d", w.readU(pz, "win0"), paid, capv)
	}
	w.must(pz, "Withdraw", "c", 0, nil, gtU("r", 0), gtU("j", 0))
	w.must(pz, "Withdraw", "h", 0, nil, gtU("r", 0), gtU("j", 1))
	w.deroIs("c", 1000+pzcRB+paid)
	w.deroIs("h", 1000) // loss = bond + fee, bounded; the bond is burned
	if w.readU(pz, "prize1") != 1000000-paid {
		t.Fatalf("carry %d", w.readU(pz, "prize1"))
	}
	// whale: 98,000 principal vs two 1,000 entrants; every entrant gets principal + bond back
	rs = w.readU(pz, "rs")
	w.at(rs)
	w.apPEnter(pz, "s1", 1000, 11)
	w.apPEnter(pz, "s2", 1000, 12)
	w.apPEnter(pz, "owner", 98000, 13)
	w.at(rs + 11)
	w.apPReveal(pz, "s1", 0, 11)
	w.apPReveal(pz, "s2", 1, 12)
	w.apPReveal(pz, "owner", 2, 13)
	w.at(w.pzcEnd(pz, rs))
	w.must(pz, "Draw", "sponsor", 0, nil)
	win, p1 := w.readU(pz, "win1"), w.readU(pz, "paid1")
	for j, n := range []string{"s1", "s2", "owner"} {
		w.must(pz, "Withdraw", n, 0, nil, gtU("r", 1), gtU("j", uint64(j)))
		want := []uint64{1000, 1000, 98000}[j] + pzcRB
		if uint64(j) == win {
			want += p1
		}
		w.deroIs(n, want)
	}
	if w.readU(pz, "tw1") != 100000 {
		t.Fatalf("tw1 %d", w.readU(pz, "tw1"))
	}
	w.pzcConserve(pz, "after censor and whale rounds")
	t.Logf("RA2-I1 bounded: censor gain %d <= cap - 1 = %d < rbond; censored entrant loses bond + fee only; whale round (win share 98%%) paid %d to j%d, every other entrant lost the fee only", paid, capv, p1, win)
}

// ---------------------------------------------------------------- RA2-I2 a: long salt, stated and bounded

// Stated residual (both versions): the commit hides the salt, so no contract can refuse a salt that is too long to
// reveal later. Measured here: a 1,024-byte salt still reveals within the 20,000 storage gas a call can buy; a
// 20,000-byte salt cannot (the call's arguments are charged as storage gas). The damage is bounded to the entrant's own
// bond and fee: Withdraw returns its principal, and the other entrants' round is unaffected. Client rule: helpers use a
// 32-hex-character salt (gtlib.new_password = secrets.token_hex(16)).
func TestR34cPrizeLongSaltBounded(t *testing.T) {
	for _, file := range []string{pzcLive, pzcV32} {
		w, _, pz := pzcReady(t, file, nil, "l", "h")
		w.must(pz, "Freeze", "owner", 0, nil)
		rs := w.readU(pz, "rs")
		w.at(rs)
		short, long := strings.Repeat("s", 1024), strings.Repeat("L", 20000)
		w.must(pz, "Enter", "h", 1000+pzcRB+pzcFee, nil, gtS("commit", apCommitNum(5, short, w.gtAuditAddr("h"))))
		w.must(pz, "Enter", "l", 1000+pzcRB+pzcFee, nil, gtS("commit", apCommitNum(6, long, w.gtAuditAddr("l"))))
		w.at(rs + 11)
		if _, gs, err := w.callFee(pz, "Reveal", "h", 0, 20000, gtU("j", 0), gtU("num", 5), gtS("salt", short)); err != nil {
			t.Fatalf("%s: a 1,024-byte salt did not reveal: %v", file, err)
		} else {
			t.Logf("%s: 1,024-byte salt revealed, storage gas %d", file, gs)
		}
		if _, gs, err := w.callFee(pz, "Reveal", "l", 0, 20000, gtU("j", 1), gtU("num", 6), gtS("salt", long)); err == nil {
			t.Fatalf("%s: a 20,000-byte salt revealed (storage %d): the stated limit is wrong", file, gs)
		} else if !strings.Contains(err.Error(), "Storage Gas") && !strings.Contains(err.Error(), "StorageGas") {
			t.Fatalf("%s: the 20,000-byte reveal failed for another reason: %.300v", file, err)
		}
		w.at(w.pzcEnd(pz, rs))
		w.must(pz, "Draw", "x", 0, nil)
		if w.readU(pz, "win0") != 0 {
			t.Fatalf("%s: the short-salt entrant must win the only revealed entry", file)
		}
		w.must(pz, "Withdraw", "l", 0, nil, gtU("r", 0), gtU("j", 1))
		w.must(pz, "Withdraw", "h", 0, nil, gtU("r", 0), gtU("j", 0))
		w.deroIs("l", 1000) // principal back; loss = bond + fee
		w.deroIs("h", 1000+pzcRB)
		w.pzcConserve(pz, file+": long-salt round")
	}
	t.Logf("RA2-I2(a) bounded on both versions: a 20,000-byte salt cannot be revealed; the entrant loses its bond + fee only")
}

// ---------------------------------------------------------------- RA2-I2 b: sponsor funds

// PoC (live v3.1, CONFIRMED): Fund adds to the round's prize and no entrypoint ever pays a sponsor back
// (gt_prize.bas Fund 155-161, Draw 170 carries the whole prize when nobody revealed); RefundFund does not exist.
func TestR34cPrizeV31SponsorFundStrandedPoC(t *testing.T) {
	w, _, pz := pzcReady(t, pzcLive, nil, "e")
	w.must(pz, "Freeze", "owner", 0, nil)
	rs := w.readU(pz, "rs")
	w.must(pz, "Fund", "sponsor", 5000, nil)
	w.apPEnter(pz, "e", 1000, 3) // enters, never reveals
	w.at(w.pzcEnd(pz, rs))
	w.must(pz, "Draw", "x", 0, nil)
	if w.readU(pz, "prize1") != 5000 {
		t.Fatalf("carry %d", w.readU(pz, "prize1"))
	}
	w.mustFail(pz, "RefundFund", "sponsor", 0, nil, "no such entrypoint in v3.1", gtU("r", 0))
	w.deroIs("sponsor", 0)
	w.pzcConserve(pz, "after the no-reveal round")
	t.Logf("RA2-I2(b) CONFIRMED on the live source: a no-reveal round carries the sponsor's 5,000 forward; no refund path")
}

// Regression (v3.2): when a round ends with no revealed entry (tw = 0), the known (non-anonymous) funders of THAT round
// may take their part back (RefundFund(r), once); only the rest (the carry-in and anonymous funds) carries forward, as
// gt_service does for a payer-less epoch (SV-06). A round with a revealed entry pays as before and refunds nothing.
func TestR34cPrizeV32RefundFund(t *testing.T) {
	w, _, pz := pzcReady(t, pzcV32, nil, "e", "f2")
	w.must(pz, "Freeze", "owner", 0, nil)
	rs := w.readU(pz, "rs")
	w.at(rs)
	w.must(pz, "Fund", "sponsor", 5000, nil)
	w.must(pz, "Fund", "sponsor", 1000, nil)
	w.must(pz, "Fund", "f2", 2000, nil)
	if err := w.callAnon(pz, "Fund", 700); err != nil {
		t.Fatalf("anonymous Fund: %v", err)
	}
	if w.readU(pz, "fk0") != 8000 || w.readU(pz, "prize0") != 8700 {
		t.Fatalf("fk0 %d prize0 %d", w.readU(pz, "fk0"), w.readU(pz, "prize0"))
	}
	w.apPEnter(pz, "e", 1000, 3) // never reveals
	w.mustFail(pz, "RefundFund", "sponsor", 0, nil, "round not drawn", gtU("r", 0))
	w.at(w.pzcEnd(pz, rs))
	w.must(pz, "Draw", "x", 0, nil)
	if w.readU(pz, "rf0") != 8000 || w.readU(pz, "prize1") != 700 {
		t.Fatalf("rf0 %d prize1 %d", w.readU(pz, "rf0"), w.readU(pz, "prize1"))
	}
	w.pzcConserve(pz, "after the no-reveal Draw")
	w.mustFail(pz, "RefundFund", "x", 0, nil, "not a funder", gtU("r", 0))
	w.mustFail(pz, "RefundFund", "sponsor", 1, nil, "no deposit", gtU("r", 0))
	w.must(pz, "RefundFund", "sponsor", 0, nil, gtU("r", 0))
	w.mustFail(pz, "RefundFund", "sponsor", 0, nil, "once", gtU("r", 0))
	w.deroIs("sponsor", 6000)
	w.pzcConserve(pz, "after one refund")
	// round 1: f2 funds again and an entrant reveals -> paid, nothing refundable
	rs = w.readU(pz, "rs")
	w.at(rs)
	w.must(pz, "Fund", "f2", 3000, nil)
	w.apPEnter(pz, "e", 1000, 4)
	w.at(rs + 11)
	w.apPReveal(pz, "e", 0, 4)
	w.at(w.pzcEnd(pz, rs))
	w.must(pz, "Draw", "x", 0, nil)
	if w.vExists(pz, "rf1") || w.readU(pz, "paid1") != 3700 {
		t.Fatalf("round 1: rf1 exists %v paid %d", w.vExists(pz, "rf1"), w.readU(pz, "paid1"))
	}
	w.mustFail(pz, "RefundFund", "f2", 0, nil, "round 1 had a revealed entry", gtU("r", 1))
	w.must(pz, "RefundFund", "f2", 0, nil, gtU("r", 0)) // its round-0 part is still there
	w.deroIs("f2", 2000)
	if w.readU(pz, "rf0") != 0 {
		t.Fatalf("rf0 %d", w.readU(pz, "rf0"))
	}
	for _, r := range []uint64{0, 1} {
		w.must(pz, "Withdraw", "e", 0, nil, gtU("r", r), gtU("j", 0))
	}
	w.pzcConserve(pz, "end")
	w.heldIs(pz, w.readU(pz, "burned"), "everything owed paid: only the burn remains")
	t.Logf("RA2-I2(b) FIXED in v3.2: no-reveal round -> 8,000 known funds refundable (6,000 + 2,000 refunded), 700 anonymous carried")
}

// ---------------------------------------------------------------- RA2-I2 c: MAT before SetMAT

// PoC (live v3.1, CONFIRMED): before SetMAT, nomat() accepts any asset, so MAT sent with a Fund is kept; once SetMAT
// names it, SweepAsset refuses it before Freeze (gt_prize.bas:289 frozen check) and after (:293 s == mat), and it is
// nobody's stake: stranded for ever.
func TestR34cPrizeV31MatBeforeSetMATPoC(t *testing.T) {
	w := gtNew(t, "owner", "sponsor", "x")
	w.at(100)
	mat := w.install("gt_attest.bas", "owner")
	w.must(mat, "Freeze", "owner", 0, nil)
	pz := w.apInstall(pzcLive, "owner")
	w.must(pz, "Fund", "sponsor", 1000, map[crypto.Hash]uint64{mat: 40}) // before SetMAT
	mh := hex.EncodeToString(mat[:])
	w.must(pz, "SetMAT", "owner", 0, nil, gtS("scidhex", mh))
	w.mustFail(pz, "SweepAsset", "owner", 0, nil, "before Freeze", gtS("scidhex", mh), gtU("amount", 40))
	w.must(pz, "Freeze", "owner", 0, nil)
	w.mustFail(pz, "SweepAsset", "owner", 0, nil, "the mat asset", gtS("scidhex", mh), gtU("amount", 40))
	if w.held(pz, mat) != 40 {
		t.Fatalf("held %d", w.held(pz, mat))
	}
	t.Logf("RA2-I2(c) CONFIRMED on the live source: 40 MAT sent before SetMAT is held and unsweepable")
}

// Regression (v3.2): SweepAsset returns any non-DERO asset, the mat asset included, BEFORE Freeze (StakeMAT needs
// Freeze, so no stake exists then); after Freeze "mat" is fixed (SetMAT refused) and never sweepable (the R34
// verifier V1 sequence is replayed: staked MAT survives every owner path).
func TestR34cPrizeV32MatBeforeSetMATSweep(t *testing.T) {
	w := gtNew(t, "owner", "sponsor", "b", "x")
	w.at(100)
	mat := w.install("gt_attest.bas", "owner")
	w.must(mat, "Freeze", "owner", 0, nil)
	w.must(mat, "Claim", "owner", gtBond, nil, gtU("from", 90), gtU("upto", 99), gtU("k", 1))
	w.must(mat, "Claim", "b", gtBond, nil, gtU("from", 90), gtU("upto", 99), gtU("k", 1))
	pz := w.apInstall(pzcV32, "owner")
	w.at(121)
	w.must(mat, "Finalize", "x", 0, nil, gtU("i", 0))
	w.must(mat, "Finalize", "x", 0, nil, gtU("i", 1))
	// AUD1-P1: Fund needs Freeze in v3.2, so the stray arrives with another pre-freeze call that expects no DERO
	w.mustFail(pz, "Fund", "sponsor", 1000, nil, "AUD1-P1: Fund before Freeze")
	w.must(pz, "SetDelay", "owner", 0, map[crypto.Hash]uint64{mat: 40}, gtU("dly", 1)) // before SetMAT
	mh := hex.EncodeToString(mat[:])
	w.must(pz, "SetMAT", "owner", 0, nil, gtS("scidhex", mh))
	w.mustFail(pz, "SweepAsset", "x", 0, nil, "owner only", gtS("scidhex", mh), gtU("amount", 40))
	w.mustFail(pz, "SweepAsset", "owner", 0, map[crypto.Hash]uint64{mat: 1}, "MAT attached", gtS("scidhex", mh), gtU("amount", 40))
	w.mustFail(pz, "SweepAsset", "owner", 0, nil, "never DERO", gtS("scidhex", crypto.ZEROHASH.String()), gtU("amount", 1))
	w.must(pz, "SweepAsset", "owner", 0, nil, gtS("scidhex", mh), gtU("amount", 40))
	if w.held(pz, mat) != 0 {
		t.Fatalf("held %d after the pre-freeze sweep", w.held(pz, mat))
	}
	w.mustFail(pz, "StakeMAT", "b", 0, map[crypto.Hash]uint64{mat: 30}, "stake before Freeze")
	w.must(pz, "Freeze", "owner", 0, nil)
	w.must(pz, "StakeMAT", "b", 0, map[crypto.Hash]uint64{mat: 30})
	w.mustFail(pz, "SetMAT", "owner", 0, nil, "V1 re-point after Freeze", gtS("scidhex", strings.Repeat("55", 32)))
	w.mustFail(pz, "SweepAsset", "owner", 0, nil, "V1 sweep staked MAT", gtS("scidhex", mh), gtU("amount", 30))
	if w.held(pz, mat) != 30 || w.readU(pz, "ms"+w.raw("b")) != 30 {
		t.Fatalf("staked MAT moved: held %d", w.held(pz, mat))
	}
	t.Logf("RA2-I2(c) FIXED in v3.2: 40 stray MAT returned before Freeze; after Freeze the 30 staked MAT survive every owner path")
}

// ---------------------------------------------------------------- v3.2 invariants

// Random rounds on v3.2 (3 seeds: 1, 2, 4; 10 rounds each, up to 12 entrants, random known / anonymous Funds in the commit
// phase (refused in the reveal phase, AUD1-P3), random withholds, random refunds): after every call the SC holds exactly pzcLiab; the winner and the
// paid amount follow the model with the strict cap; a no-reveal round makes exactly its known funds refundable;
// nothing stays stuck (every entry withdrawn, every refund taken, the carry drained: only the burn remains).
func TestR34cPrizeV32Invariants(t *testing.T) {
	users := r33Names("p", 16)
	for _, seed := range []int64{1, 2, 4} {
		rng := mrand.New(mrand.NewSource(seed))
		w, _, pz := pzcReady(t, pzcV32, nil, users...)
		w.must(pz, "Freeze", "owner", 0, nil)
		rb, fee, maxn := w.readU(pz, "rbond"), w.readU(pz, "fee"), w.readU(pz, "maxn")
		capv := vMin(rb, maxn*fee) - 1
		type ent struct {
			who string
			num uint64
			rev bool
		}
		var pending [][2]uint64
		funded := map[uint64]map[string]uint64{} // round -> known funder -> amount
		var refundable [][2]interface{}
		burn := uint64(0)
		noRev, refunds := 0, 0
		for round := 0; round < 10; round++ {
			r, rs := w.readU(pz, "rd"), w.readU(pz, "rs")
			funded[r] = map[string]uint64{}
			w.at(rs)
			fund := func() {
				a := uint64(1 + rng.Intn(20000))
				if rng.Intn(3) == 0 {
					if err := w.callAnon(pz, "Fund", a); err != nil {
						t.Fatalf("anon Fund: %v", err)
					}
				} else {
					who := []string{"sponsor", "x"}[rng.Intn(2)]
					w.must(pz, "Fund", who, a, nil)
					funded[r][who] += a
				}
				w.pzcConserve(pz, "Fund")
			}
			forced := round%4 == 3 // a forced no-reveal round with a known fund (the rng alone may draw none)
			if rng.Intn(3) != 0 {
				fund()
			}
			if forced {
				w.must(pz, "Fund", "x", 777, nil)
				funded[r]["x"] += 777
				w.pzcConserve(pz, "Fund")
			}
			n := rng.Intn(9)
			es := make([]ent, n)
			for j := 0; j < n; j++ {
				es[j] = ent{users[j], uint64(rng.Int63() >> 8), rng.Intn(3) != 0 && !forced}
				w.apPEnter(pz, users[j], 1000+uint64(rng.Intn(5000)), es[j].num)
				burn += fee
				if !es[j].rev {
					burn += rb
				}
				w.pzcConserve(pz, "Enter")
			}
			if rng.Intn(3) == 0 {
				w.at(rs + 10) // the last commit-phase block: still fundable
				fund()
			}
			w.at(rs + 11 + uint64(rng.Intn(10)))
			if rng.Intn(3) == 0 { // AUD1-P3: refused once the commit phase has closed
				w.mustFail(pz, "Fund", "sponsor", 1+uint64(rng.Intn(20000)), nil, "AUD1-P3: Fund in the reveal phase")
				w.pzcConserve(pz, "refused Fund")
			}
			var nums, wts []uint64
			var revs []bool
			for j, e := range es {
				nums, revs = append(nums, e.num), append(revs, e.rev)
				wts = append(wts, w.readU(pz, "t"+apU(r)+"_"+apU(uint64(j))))
				if e.rev {
					w.apPReveal(pz, e.who, uint64(j), e.num)
					w.pzcConserve(pz, "Reveal")
				}
			}
			w.at(w.pzcEnd(pz, rs) + uint64(rng.Intn(30)))
			prize, fk := w.readU(pz, "prize"+apU(r)), w.readU(pz, "fk"+apU(r))
			w.must(pz, "Draw", users[rng.Intn(len(users))], 0, nil)
			w.pzcConserve(pz, "Draw")
			win := r33PrizeWinner(nums, wts, revs)
			paid, _ := w.vOptU(pz, "paid"+apU(r))
			var sumK uint64
			for _, v := range funded[r] {
				sumK += v
			}
			if fk != sumK {
				t.Fatalf("seed %d round %d: fk %d, model %d", seed, r, fk, sumK)
			}
			if win < 0 {
				if paid != 0 || w.readU(pz, "rf"+apU(r)) != fk || w.readU(pz, "prize"+apU(r+1)) != prize-fk {
					t.Fatalf("seed %d round %d: no revealer: paid %d rf %d carry %d (prize %d fk %d)", seed, r, paid, w.readU(pz, "rf"+apU(r)), w.readU(pz, "prize"+apU(r+1)), prize, fk)
				}
				noRev++
				for who, a := range funded[r] {
					refundable = append(refundable, [2]interface{}{r, who})
					_ = a
				}
			} else {
				if w.vExists(pz, "rf"+apU(r)) || w.readU(pz, "win"+apU(r)) != uint64(win) || paid != vMin(prize, capv) || w.readU(pz, "prize"+apU(r+1)) != prize-paid {
					t.Fatalf("seed %d round %d: win %d (model %d) paid %d (prize %d cap %d)", seed, r, w.readU(pz, "win"+apU(r)), win, paid, prize, capv)
				}
			}
			if paid >= rb || paid >= maxn*fee {
				t.Fatalf("seed %d round %d: paid %d not strictly below the cap", seed, r, paid)
			}
			for j := range es {
				pending = append(pending, [2]uint64{r, uint64(j)})
			}
			keep := pending[:0]
			for _, k := range pending {
				if rng.Intn(3) == 0 {
					keep = append(keep, k)
					continue
				}
				w.must(pz, "Withdraw", users[k[1]], 0, nil, gtU("r", k[0]), gtU("j", k[1]))
				w.pzcConserve(pz, "Withdraw")
				w.mustFail(pz, "Withdraw", users[k[1]], 0, nil, "double", gtU("r", k[0]), gtU("j", k[1]))
			}
			pending = keep
			if rng.Intn(2) == 0 && len(refundable) > 0 {
				i := rng.Intn(len(refundable))
				rr, who := refundable[i][0].(uint64), refundable[i][1].(string)
				w.must(pz, "RefundFund", who, 0, nil, gtU("r", rr))
				w.mustFail(pz, "RefundFund", who, 0, nil, "once", gtU("r", rr))
				refundable = append(refundable[:i], refundable[i+1:]...)
				refunds++
				w.pzcConserve(pz, "RefundFund")
			}
			if b := w.readU(pz, "burned"); b != burn {
				t.Fatalf("seed %d round %d: burned %d, model %d", seed, r, b, burn)
			}
		}
		for _, k := range pending {
			w.must(pz, "Withdraw", users[k[1]], 0, nil, gtU("r", k[0]), gtU("j", k[1]))
		}
		for _, x := range refundable {
			w.must(pz, "RefundFund", x[1].(string), 0, nil, gtU("r", x[0].(uint64)))
			refunds++
		}
		if noRev == 0 || refunds == 0 {
			t.Fatalf("seed %d: the run exercised %d no-reveal rounds and %d refunds", seed, noRev, refunds)
		}
		w.pzcConserve(pz, "every entry withdrawn, every refund taken")
		for k := 0; w.readU(pz, "prize"+apU(w.readU(pz, "rd"))) > 0; k++ {
			r, rs := w.readU(pz, "rd"), w.readU(pz, "rs")
			w.at(rs)
			w.apPEnter(pz, users[0], 1000, uint64(k))
			burn += fee
			w.at(rs + 11)
			w.apPReveal(pz, users[0], 0, uint64(k))
			w.at(w.pzcEnd(pz, rs))
			w.must(pz, "Draw", "sponsor", 0, nil)
			w.must(pz, "Withdraw", users[0], 0, nil, gtU("r", r), gtU("j", 0))
			if k > 300 {
				t.Fatalf("seed %d: the carry does not drain", seed)
			}
		}
		w.heldIs(pz, burn, "nothing owed is stuck: only the burn remains")
		t.Logf("seed %d: %d rounds (%d without a reveal, %d refunds), strict cap %d, SC drained to the burn %d (= model)", seed, w.readU(pz, "rd"), noRev, refunds, capv, burn)
	}
}

// v3.2 gas: the worst Draw (64 entries, all revealed, the pick on the LAST entry j = 63 so the second loop walks all
// 64; AUD5-P1: nums 0..63 picked j = 2 and measured a near-best case), Fund (first known funder of a round),
// RefundFund, within the mainnet limits.
func TestR34cPrizeV32Gas(t *testing.T) {
	users := r33Names("g", 64)
	w, _, pz := pzcReady(t, pzcV32, nil, users...)
	w.must(pz, "SetParams", "owner", 0, nil, pzcParams(pzcRB, 10, 20, 64, 100, 100)...)
	w.must(pz, "Freeze", "owner", 0, nil)
	rs := w.readU(pz, "rs")
	w.at(rs)
	w.must(pz, "Fund", "sponsor", 5000, nil)
	nums := make([]uint64, 64)
	nums[63] = 63500 // sd = 63,500 < tw = 64,000: pick 63,500 lands in the last entry's weight range
	for i, u := range users {
		w.apPEnter(pz, u, 1000, nums[i])
	}
	w.at(rs + 11)
	for i, u := range users {
		w.apPReveal(pz, u, uint64(i), nums[i])
	}
	w.at(w.pzcEnd(pz, rs))
	w.must(pz, "Draw", "x", 0, nil)
	if w.readU(pz, "win0") != 63 {
		t.Fatalf("AUD5-P1: the gas scenario picked winner %d, not the last entry 63", w.readU(pz, "win0"))
	}
	if g := w.gas[pzcV32+":Draw"]; g[0] >= vComputeLimit || g[0] < 7000000 {
		t.Fatalf("AUD5-P1: worst-case Draw compute %d not in [7,000,000, %d) (the sidecar states 7,120,000)", g[0], vComputeLimit)
	}
	rs = w.readU(pz, "rs")
	w.at(rs)
	w.must(pz, "Fund", "sponsor", 5000, nil)
	w.at(w.pzcEnd(pz, rs))
	w.must(pz, "Draw", "x", 0, nil)
	w.must(pz, "RefundFund", "sponsor", 0, nil, gtU("r", 1))
	vGas(t, w, pzcV32)
}

// ---------------------------------------------------------------- sim pre-flight (the gt_cycle m3_round flow on v3.2)

// The main flow of playbooks/gt_cycle.py m3_round with --prize-version v3.2, on the DVM simulator: owner installs,
// SetParams / SetFees / SetMAT / Freeze as deploy() does, two entrants Enter at rs (not in the Freeze block), the
// owner Funds, both Reveal, Draw, both Withdraw; a second round reads the delayed rs. The record (labels only, no
// address or SCID) is written to $GT_PRIZE_V32_PREFLIGHT_OUT when set.
func TestR34cPrizeV32SimPreflight(t *testing.T) {
	w, _, pz := pzcReady(t, pzcV32, []string{"m1"}, "m1", "m2")
	_, _, gsInstall, err := gtInstallCapped(w.s, gtCodeV3(t, pzcV32), w.addr["owner"])
	if err != nil {
		t.Fatal(err)
	}
	w.must(pz, "SetParams", "owner", 0, nil, pzcParams(10000, 20, 20, 32, 100, 100)...)
	w.must(pz, "SetFees", "owner", 0, nil, gtU("fee", 1000), gtU("minp", 1000))
	fh := w.s.height
	w.must(pz, "Freeze", "owner", 0, nil)
	var rounds []map[string]interface{}
	for k := 0; k < 2; k++ {
		r, rs := w.readU(pz, "rd"), w.readU(pz, "rs")
		openedAt := fh
		if k > 0 {
			openedAt = pzcDrawH[pz]
		}
		w.at(openedAt)
		refused := w.call(pz, "Enter", "m1", 100000+10000+1000, nil, gtS("commit", apCommitNum(uint64(10+k), "s-m1", w.gtAuditAddr("m1")))) != nil
		w.at(rs)
		w.apPEnter(pz, "m1", 100000, uint64(10+k))
		w.apPEnter(pz, "m2", 100000, uint64(20+k))
		w.must(pz, "Fund", "owner", 10000, nil)
		w.at(rs + 21)
		w.apPReveal(pz, "m1", 0, uint64(10+k))
		w.apPReveal(pz, "m2", 1, uint64(20+k))
		dh := rs + 41
		w.at(dh)
		w.must(pz, "Draw", "owner", 0, nil)
		rounds = append(rounds, map[string]interface{}{"round": r, "rs": rs, "opened_at": openedAt, "enter_in_opening_block_refused": refused,
			"entrants": w.readU(pz, "n"+apU(r)), "tw": w.readU(pz, "tw"+apU(r)), "winner_index": w.readU(pz, "win"+apU(r)),
			"prize": w.readU(pz, "prize"+apU(r)), "paid": w.readU(pz, "paid"+apU(r)), "carried": w.readU(pz, "prize"+apU(r+1)),
			"next_rs": w.readU(pz, "rs"), "draw_height": dh})
		w.must(pz, "Withdraw", "m1", 0, nil, gtU("r", r), gtU("j", 0))
		w.must(pz, "Withdraw", "m2", 0, nil, gtU("r", r), gtU("j", 1))
		w.pzcConserve(pz, "pre-flight round")
		if !refused || w.readU(pz, "paid"+apU(r)) != vMin(w.readU(pz, "prize"+apU(r)), 9999) || w.readU(pz, "rs") != dh+1 {
			t.Fatalf("pre-flight round %d: %v", r, rounds[k])
		}
		pzcSetDrawH(w, pz, dh)
	}
	rec := map[string]interface{}{"kind": "gt_prize_v32_sim_preflight", "network": "sim (DVM simulator, dvm/r34c_prize_v32_test.go)",
		"source": "gametheory/contracts/r34/gt_prize_v32.bas", "ver": w.readU(pz, "ver"), "dly": w.readU(pz, "dly"),
		"install_storage_gas": gsInstall, "rounds": rounds, "burned": w.readU(pz, "burned"), "held_end": w.held(pz, crypto.ZEROHASH),
		"wallets": []string{"m1", "m2"}, "flow": "playbooks/gt_cycle.py m3_round (--prize-version v3.2)"}
	b, _ := json.MarshalIndent(rec, "", " ")
	if strings.Contains(string(b), hex.EncodeToString(pz[:])) || strings.Contains(string(b), "deto1") || strings.Contains(string(b), "dero1") {
		t.Fatalf("the record holds an SCID or an address")
	}
	if out := os.Getenv("GT_PRIZE_V32_PREFLIGHT_OUT"); out != "" {
		if err := os.WriteFile(out, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("v3.2 pre-flight: install storage gas %d; rounds %v", gsInstall, rounds)
}

// pzcSetDrawH remembers the last Draw height in the test (not in the contract): the next round opened there.
var pzcDrawH = map[crypto.Hash]uint64{}

func pzcSetDrawH(w *gtWorld, pz crypto.Hash, h uint64) { pzcDrawH[pz] = h }
