package dvm

// R34 closure (child rft GT-B41, GT-B50, GT-B59, GT-B80, GT-B83): gt_audit v3.4, a NEW source
// gametheory/contracts/r34/gt_audit_v34.bas (sidecar gametheory/contracts/r34/gt_audit_v34.md). D-21 NON-CONSENSUS:
// tests only, no DVM semantics, gas schedule or chain code is changed. The live v3.3 source
// gametheory/contracts/gt_audit.bas is installed next to v3.4 in every proof-of-concept, so each finding is shown on
// the code that runs on mainnet (CONFIRMED) and the fix (or the bound of a stated limit) on v3.4.
//
//   GT-B41 RA2-01  a squat of all maxn slots that reveals the correct answer costs maxn * (e_r - gs) <= maxn on v3.3;
//                  v3.4 e_r = floor(b / maxn) + efee prices it at exactly maxn * efee (owner-set, >= maxn)
//   GT-B50 RA1-03  v3.3 e_r = max(efee, ceil(b / maxn)) makes the honest full-round net depend on b mod maxn (0 or -1);
//                  v3.4 (floor + efee): the honest worst case is exactly -efee for every b, I2 still holds
//   GT-B50 R3      one junk revealer sets disp = 1, shrinks the matchers' pool by ceil(b / nr) and makes Settle burn
//                  floor(b / nr) + (b mod nr): DECIDED stated limit
//                  (paying the matchers the whole bounty re-opens GA34-01 c: shown on a mutated v3.4)
//   GT-B50 R4      a censored RevealSponsor forces path 2: DECIDED stated limit, damage bounded (sponsor pays b, never
//                  more; every revealer floor(b / nr); nobody is paid above a matcher)
//   GT-B50 wording no carry: a round is funded only by its Post deposit; nr / nw / nd count KEYS (Sybils included)
//   GT-B83         PoW-gated Enter: SetWork(pw), p+pw snapshot at Post, credits w<e>_<tag> proven from anchored
//                  main-chain blocks (Anchor / Work / WorkParent, the gt_pool v3 proof); off (pw = 0) by default
//   GT-B59 / B80   the 8,895-byte header is in the sidecar; install storage gas measured by TestR34InstallCapEveryContract
// Helpers are prefixed "v34" so they cannot collide with other R34 workstreams' test helpers.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

const (
	v34File = "r34/gt_audit_v34.bas"
	v33File = "gt_audit.bas" // the live v3.3 source (mainnet code = this file)
)

// v34Ready installs file (capped, the chain's SCDATA) at 100 with maxn and efee (0 keeps the Initialize 1000), freezes.
func v34Ready(t *testing.T, file string, maxn, efee uint64, names ...string) (*gtWorld, crypto.Hash) {
	t.Helper()
	w := gtNew(t, append([]string{"owner"}, names...)...)
	w.at(100)
	sc := w.apInstall(file, "owner")
	w.must(sc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", maxn))
	if efee != 0 {
		w.must(sc, "SetFees", "owner", 0, nil, gtU("efee", efee))
	}
	w.must(sc, "Freeze", "owner", 0, nil)
	return w, sc
}

// v34Round: honest auditors enter at 205, sybils (the sponsor's own keys) at 220, the sponsor reveals sAns (or
// withholds when sAns == ""), entrant j reveals ans[j] ("" = silent), Settle, every credited entrant withdraws (checked
// with deroIs). Returns the world, the round and the sponsor's net cost = bounty + sum over sybils (bond + e_r - paid).
func v34Round(t *testing.T, file string, maxn, bounty, efee uint64, honest, sybils []string, sAns string, ans map[string]string) (w *gtWorld, sc crypto.Hash, a uint64, cost int64) {
	t.Helper()
	w, sc = v34Ready(t, file, maxn, efee, append(append([]string{"other"}, honest...), sybils...)...)
	w.at(apStart)
	commitAns := sAns
	if commitAns == "" {
		commitAns = apAns("good")
	}
	a = w.apPost(sc, bounty, commitAns, "pepper")
	all := append(append([]string{}, honest...), sybils...)
	w.at(205)
	for _, nm := range honest {
		w.r3pEnter(sc, a, nm, v34Or(ans[nm]))
	}
	w.at(220)
	for _, nm := range sybils {
		w.r3pEnter(sc, a, nm, v34Or(ans[nm]))
	}
	if sAns != "" {
		w.at(221)
		w.apSponsor(sc, a, sAns, "pepper")
	}
	w.at(241)
	for j, nm := range all {
		if ans[nm] != "" {
			w.apReveal(sc, a, uint64(j), nm, ans[nm])
		}
	}
	w.at(261)
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
	e := w.r3pE(sc, a)
	cost = int64(bounty)
	for j, nm := range all {
		cr := w.readU(sc, w.apEKey(a, uint64(j), "cr"))
		if cr > 0 {
			w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)))
			w.deroIs(nm, cr)
		}
		if j >= len(honest) {
			cost += int64(apBond+e) - int64(cr)
		}
	}
	if w.readU(sc, w.apKey(a, "sb")) > 0 {
		w.must(sc, "Reclaim", "owner", 0, nil, gtU("a", a))
		cost -= int64(w.readU(sc, w.apKey(a, "sb")))
	}
	w.apAuditConserve(sc, "after the round")
	w.heldIs(sc, w.readU(sc, "burned"), "only the burn remains")
	return
}

func v34Or(a string) string {
	if a == "" {
		return apAns("silent-commit")
	}
	return a
}

func v34All(names []string, ans string) map[string]string {
	m := map[string]string{}
	for _, n := range names {
		m[n] = ans
	}
	return m
}

// ---------------------------------------------------------------- GT-B41 RA2-01

// TestR34V34SquatPriced: RA2-01 on the live v3.3 (CONFIRMED: maxn * (e_r - gs) <= maxn) and the fix on v3.4 (exactly
// maxn * efee). The squatter computes the answer, takes every slot at the Post block and reveals it.
func TestR34V34SquatPriced(t *testing.T) {
	const maxn = 16
	good := apAns("good")
	for _, file := range []string{v33File, v34File} {
		for _, b := range []uint64{100000, 100001} {
			for _, efee := range []uint64{1000, 1} {
				sy := r33Names("Q", maxn)
				w, sc := v34Ready(t, file, maxn, efee, append(sy, "honest", "other")...)
				w.at(apStart)
				a := w.apPost(sc, b, good, "pepper")
				e, gs := w.r3pE(sc, a), w.readU(sc, w.apKey(a, "gs"))
				for _, nm := range sy {
					w.r3pEnter(sc, a, nm, good)
				}
				w.at(205)
				w.mustFail(sc, "Enter", "honest", apBond+e, nil, "round squatted",
					gtU("a", a), gtS("commit", apAuditorCommit(good, a, "s-honest", w.gtAuditAddr("honest"))))
				w.at(221)
				w.apSponsor(sc, a, good, "pepper")
				w.at(241)
				for j, nm := range sy {
					w.apReveal(sc, a, uint64(j), nm, good)
				}
				w.at(261)
				w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
				share := w.readU(sc, w.apKey(a, "share"))
				var out uint64
				for j, nm := range sy {
					w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)))
					w.deroIs(nm, apBond+share)
					out += apBond + share
				}
				w.apAuditConserve(sc, "after the squat")
				net := int64(maxn)*int64(apBond+e) - int64(out)
				t.Logf("%-22s b %6d efee %4d: e_r %5d gs %5d share %5d -> squat of %d slots costs %6d", file, b, efee, e, gs, share, maxn, net)
				if share != gs {
					t.Fatalf("%s: full-round share %d != gs %d", file, share, gs)
				}
				switch file {
				case v33File:
					if net != int64(maxn)*int64(e-gs) || net > maxn {
						t.Fatalf("v3.3: squat cost %d, want maxn*(e_r-gs) = %d <= maxn (RA2-01 PoC)", net, int64(maxn)*int64(e-gs))
					}
				case v34File:
					if e != b/maxn+efee || gs != b/maxn {
						t.Fatalf("v3.4: e_r %d gs %d, want floor(b/maxn)+efee = %d", e, gs, b/maxn+efee)
					}
					if net != int64(maxn)*int64(efee) {
						t.Fatalf("v3.4: squat cost %d, want maxn * efee = %d", net, maxn*efee)
					}
				}
			}
		}
	}
	t.Logf("RA2-01: CONFIRMED on v3.3 (<= maxn atomic); FIXED on v3.4: a full squat costs exactly maxn * efee, burned")
}

// ---------------------------------------------------------------- GT-B50 RA1-03 (+ I2, I3, the trade-off)

// TestR34V34EfeeFloor: e_r = floor(b/maxn) + efee and gs = floor(b/maxn) for every case; a full honest round nets
// exactly -efee (v3.3: 0 or -1 depending on b mod maxn, unrelated to efee); a full own-key fill costs the sponsor
// b + k * efee >= b (I2); a partial fill's saving is k * (floor(b/(h+k)) - gs - efee), below v3.3's.
func TestR34V34EfeeFloor(t *testing.T) {
	cases := []struct{ maxn, b, efee uint64 }{
		{16, 100000, 1000}, {16, 100001, 1000}, {16, 100015, 1}, {16, 5, 1000}, {16, 16000, 1000}, {32, 100000, 1},
		{7, 100000, 3}, {1, 100000, 1000}, {16, 1000000000000, 1000}, {16, 1, 1},
	}
	for _, c := range cases {
		w, sc := v34Ready(t, v34File, c.maxn, c.efee, "A")
		w.at(apStart)
		a := w.apPost(sc, c.b, apAns("g"), "s")
		if e, gs := w.r3pE(sc, a), w.readU(sc, w.apKey(a, "gs")); e != c.b/c.maxn+c.efee || gs != c.b/c.maxn {
			t.Fatalf("maxn %d b %d efee %d: e_r %d gs %d", c.maxn, c.b, c.efee, e, gs)
		}
		w.r3pEnter(sc, a, "A", apAns("g"))
		if w.readU(sc, "burned") != c.b/c.maxn+c.efee {
			t.Fatalf("burned %d, want e_r", w.readU(sc, "burned"))
		}
	}
	good := apAns("good")
	for _, b := range []uint64{100000, 100001, 100015} {
		hs := r33Names("H", 16)
		_, sc3, a3, _ := v34RoundW(t, v33File, 16, b, 1000, hs, nil, good, v34All(hs, good))
		_ = sc3
		_ = a3
		w4, sc4, a4, _ := v34Round(t, v34File, 16, b, 1000, hs, nil, good, v34All(hs, good))
		e4, s4 := w4.r3pE(sc4, a4), w4.readU(sc4, w4.apKey(a4, "share"))
		if int64(s4)-int64(e4) != -1000 {
			t.Fatalf("v3.4 b %d: full honest net %d, want -efee", b, int64(s4)-int64(e4))
		}
		t.Logf("b %d: v3.3 full honest net %d (rounding), v3.4 %d (= -efee, the stated slot price)", b, v34LastNet, int64(s4)-int64(e4))
	}
	// I2 full fill and the partial-fill saving (R1) on both versions
	for _, file := range []string{v33File, v34File} {
		for _, k := range []int{12, 4} {
			hs, ys := r33Names("H", 4), r33Names("Y", k)
			_, _, _, cost := v34Round(t, file, 16, 100001, 1000, hs, ys, good, v34All(append(append([]string{}, hs...), ys...), good))
			gain := int64(100001) - cost
			t.Logf("%-22s 4 honest + %2d own keys: sponsor net cost %d (gain %d)", file, k, cost, gain)
			if file == v34File {
				share := uint64(100001) / uint64(4+k)
				want := int64(k) * (int64(share) - int64(100001/16) - 1000)
				if gain != want {
					t.Fatalf("v3.4 k %d: gain %d, model k*(floor(b/(h+k)) - gs - efee) = %d", k, gain, want)
				}
				if k == 12 && cost != 100001+12*1000 {
					t.Fatalf("v3.4 full fill cost %d, want b + k*efee", cost)
				}
			}
		}
	}
}

var v34LastNet int64

// v34RoundW is v34Round that records the honest full-round net in v34LastNet (used for the v3.3 side).
func v34RoundW(t *testing.T, file string, maxn, b, efee uint64, h, y []string, s string, ans map[string]string) (*gtWorld, crypto.Hash, uint64, int64) {
	w, sc, a, cost := v34Round(t, file, maxn, b, efee, h, y, s, ans)
	v34LastNet = int64(w.readU(sc, w.apKey(a, "share"))) - int64(w.r3pE(sc, a))
	if file == v33File {
		want := int64(b/maxn) - int64((b+maxn-1)/maxn)
		if v34LastNet != want {
			t.Fatalf("v3.3 b %d: honest net %d, want floor - ceil = %d (RA1-03 PoC)", b, v34LastNet, want)
		}
	}
	return w, sc, a, cost
}

// ---------------------------------------------------------------- GT-B50 R3 / RR2-02 (DECIDED: stated limit)

// TestR34V34DisputeSpoofBounded: one junk revealer on an agreed round, on v3.3 (PoC) and v3.4 (bound): disp 1, nd 1,
// the matchers split b * m / nr, the junk revealer loses e_r and gains nothing, nothing goes to the sponsor. Then the
// only fix that would stop the burn (pay the matchers the whole bounty) is planted in v3.4 and shown to re-open
// GA34-01 c: a sponsor with a WRONG answer matched by its own keys takes the bounty back.
func TestR34V34DisputeSpoofBounded(t *testing.T) {
	good, junk := apAns("good"), apAns("junk")
	hs := []string{"H00", "H01", "H02"}
	// R3D-01 / E2-01: the pool shrinks by ceil(b/nr) and the burn is floor(b/nr) + (b mod nr); the two are equal only
	// when b mod nr <= 1 (b 100,000 / 100,001), b 100,002 / 100,003 burn 1 / 2 above ceil
	for _, b := range []uint64{apFund, apFund + 1, apFund + 2, apFund + 3} {
		for _, file := range []string{v33File, v34File} {
			ans := v34All(hs, good)
			ans["J"] = junk
			w, sc, a, _ := v34Round(t, file, 16, b, 1000, append(append([]string{}, hs...), "J"), nil, good, ans)
			e := w.r3pE(sc, a)
			nr := w.readU(sc, w.apKey(a, "nr"))
			share, rem := w.readU(sc, w.apKey(a, "share")), w.readU(sc, w.apKey(a, "rem"))
			if nr != 4 || w.readU(sc, w.apKey(a, "disp")) != 1 || w.readU(sc, w.apKey(a, "nd")) != 1 || w.readU(sc, w.apKey(a, "nw")) != 3 ||
				share != (b*3/4)/3 || rem != b-3*share || w.readU(sc, w.apKey(a, "sb")) != 0 {
				t.Fatalf("%s b %d: disp/nd/nw/share/rem/sb unexpected", file, b)
			}
			pool := w.readU(sc, w.apKey(a, "pool"))
			if rem != b/nr+b%nr || b-pool != (b+nr-1)/nr || (rem == (b+nr-1)/nr) != (b%nr <= 1) {
				t.Fatalf("%s b %d: burn %d is not floor(b/nr) + (b mod nr) %d, or the pool shrink %d is not ceil(b/nr) %d", file, b, rem, b/nr+b%nr, b-pool, (b+nr-1)/nr)
			}
			if cr := w.readU(sc, w.apEKey(a, 3, "cr")); cr != apBond {
				t.Fatalf("%s: junk credit %d, want its bond only", file, cr)
			}
			t.Logf("%-22s b %d: junk revealer pays e_r %d, burns %d = floor(b/nr) + (b mod nr); the matchers' pool shrinks by ceil(b/nr) (share %d instead of %d); gains 0", file, b, e, rem, share, b/3)
		}
	}
	// the counterfactual "fix": matchers take the whole bounty (pool = b)
	code := gtCodeV3(t, v34File)
	old := "174 LET pool = b * m / nr\n"
	if strings.Count(code, old) != 1 {
		t.Fatalf("Settle line 174 not found once")
	}
	mut := strings.Replace(code, old, "174 LET pool = b\n", 1)
	costOf := func(src string) int64 {
		w := gtNew(t, "owner", "other", "H0", "H1", "H2", "H3", "Y0", "Y1")
		w.at(100)
		sc, _, _, err := gtInstallCapped(w.s, src, w.addr["owner"])
		if err != nil {
			t.Fatal(err)
		}
		w.owners[sc] = "mut"
		w.must(sc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", 16))
		w.must(sc, "Freeze", "owner", 0, nil)
		w.at(apStart)
		a := w.apPost(sc, apFund, junk, "pepper") // the sponsor commits a WRONG answer
		e := w.r3pE(sc, a)
		for _, n := range []string{"H0", "H1", "H2", "H3"} {
			w.r3pEnter(sc, a, n, good)
		}
		for _, n := range []string{"Y0", "Y1"} {
			w.r3pEnter(sc, a, n, junk)
		}
		w.at(221)
		w.apSponsor(sc, a, junk, "pepper")
		w.at(241)
		for j, n := range []string{"H0", "H1", "H2", "H3", "Y0", "Y1"} {
			an := good
			if j >= 4 {
				an = junk
			}
			w.apReveal(sc, a, uint64(j), n, an)
		}
		w.at(261)
		w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
		cost := int64(apFund)
		for j := uint64(4); j < 6; j++ {
			cost += int64(apBond+e) - int64(w.readU(sc, w.apEKey(a, j, "cr")))
		}
		return cost
	}
	real, mutated := costOf(code), costOf(mut)
	t.Logf("sponsor-wrong + 2 own matching keys vs 4 honest: v3.4 sponsor cost %d; with pool = b: %d", real, mutated)
	if mutated >= int64(apFund)/2 || real < int64(apFund)*4/6 {
		t.Fatalf("counterfactual not shown: real %d mutated %d", real, mutated)
	}
	t.Logf("R3 DECIDED: the burn of floor(b/nr) + (b mod nr) per junk revealer is the price of I1; read nd against nr (and re-derive)")
}

// ---------------------------------------------------------------- GT-B50 R4 / RR2-03 (DECIDED: stated limit)

// TestR34V34SponsorCensorBounded: a RevealSponsor that never lands (censored) forces path 2. Bound: the sponsor pays
// exactly b (nothing more, and nothing comes back), every revealer, a lazy one included, gets floor(b/nr) + bond, so
// the censor earns no more than any revealer; a late RevealSponsor is refused (the contract cannot reopen the window).
func TestR34V34SponsorCensorBounded(t *testing.T) {
	good := apAns("good")
	hs := []string{"H0", "H1", "H2"}
	ans := v34All(hs, good)
	ans["L"] = apAns("lazy")
	ans["C"] = good // the censor (it produced the sponsor window's blocks)
	all := append(append([]string{}, hs...), "L", "C")
	for _, file := range []string{v33File, v34File} {
		w, sc, a, _ := v34Round(t, file, 16, apFund, 1000, all, nil, "", ans)
		if w.readU(sc, w.apKey(a, "mode")) != 2 || w.readU(sc, w.apKey(a, "sb")) != 0 {
			t.Fatalf("%s: not path 2", file)
		}
		share := w.readU(sc, w.apKey(a, "share"))
		for j := range all {
			if cr := w.readU(sc, w.apEKey(a, uint64(j), "cr")); cr != apBond+apFund/5 {
				t.Fatalf("%s: entrant %d credit %d", file, j, cr)
			}
		}
		if share != apFund/5 {
			t.Fatalf("%s: share %d", file, share)
		}
		t.Logf("%-22s censored sponsor: every revealer (lazy and censor included) gets %d; sponsor cost %d, nothing back", file, share, apFund)
	}
	// the window cannot be reopened: RevealSponsor one block after t + revealw is refused
	w, sc := v34Ready(t, v34File, 16, 0, "A")
	w.at(apStart)
	a := w.apPost(sc, apFund, good, "pepper")
	w.at(241)
	w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "after the sponsor window", gtU("a", a), gtS("answer", good), gtS("salt", "pepper"))
	w.at(240)
	w.apSponsor(sc, a, good, "pepper")
}

// ---------------------------------------------------------------- GT-B50 header wording: no carry, counts are keys

func TestR34V34NoCarryKeysCounted(t *testing.T) {
	good := apAns("good")
	hs, ys := []string{"H0", "H1"}, []string{"Y0", "Y1"}
	w, sc, a, cost := v34Round(t, v34File, 16, apFund, 1000, hs, ys, good, v34All(append(append([]string{}, hs...), ys...), good))
	if w.read(sc, "carry") != nil || w.read(sc, w.apKey(a, "carry")) != nil {
		t.Fatalf("a carry key exists")
	}
	if w.readU(sc, w.apKey(a, "bounty")) != apFund || w.readU(sc, w.apKey(a, "fund")) != apFund {
		t.Fatalf("bounty/fund not the Post deposit")
	}
	if w.readU(sc, w.apKey(a, "nr")) != 4 || w.readU(sc, w.apKey(a, "nw")) != 4 {
		t.Fatalf("own keys not counted like any revealer")
	}
	w.at(300)
	w.mustFail(sc, "Post", "owner", 0, nil, "no zero-deposit Post (nothing else can fund a round)",
		gtU("task", 1), gtU("from", 150), gtU("upto", 299), gtS("commit", apSha("z")))
	t.Logf("no carry; nr = nw = 4 counts 2 honest + 2 own keys; sponsor net cost %d >= bounty - own shares", cost)
}

// ---------------------------------------------------------------- GT-B83 PoW-gated Enter

// v34Prove anchors block blk at its height and proves it (Work) one block later; parent proves a block whose id is the
// tip of an already proven child (WorkParent). Returns the error of the proof call.
func v34Prove(w *gtWorld, sc crypto.Hash, blk *plBlock, h uint64, parent bool) error {
	w.t.Helper()
	if !parent {
		if _, _, err := w.runAt(sc, blk.id, h, "Anchor", "other", 0); err != nil {
			w.t.Fatalf("anchor %d: %v", h, err)
		}
	}
	var later crypto.Hash
	later[0], later[1], later[2] = byte(h), byte(h>>8), 0x34
	entry := "Work"
	if parent {
		entry = "WorkParent"
	}
	_, _, err := w.runAt(sc, later, h+50, entry, "other", 20000, gtU("h", h), gtS("hx", blk.hx), gtU("ntx", blk.ntx))
	return err
}

// v34Block is a 10-miniblock block of height h with tags for the 9 non-final miniblocks (the 10th is final, tag fin).
func v34Block(t *testing.T, base r33Block, h uint64, tags []string, fin string, tip []byte) *plBlock {
	t.Helper()
	all := append(append([]string{}, tags...), fin)
	kh, final := make([]int, 10), make([]bool, 10)
	for i := range kh {
		kh[i] = i
	}
	final[9] = true
	return p3Synth(t, base, h, all, kh, final, tip, 1)
}

func v34Rep(tag string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = tag
	}
	return out
}

func TestR34V34PowGateOffByDefault(t *testing.T) {
	w, sc := v34Ready(t, v34File, 16, 0, "A")
	if w.readU(sc, "pw") != 0 || w.readU(sc, "pwin") != 400 || w.readU(sc, "ver") != 34 {
		t.Fatalf("pw %d pwin %d ver %d", w.readU(sc, "pw"), w.readU(sc, "pwin"), w.readU(sc, "ver"))
	}
	w.at(apStart)
	a := w.apPost(sc, apFund, apAns("g"), "s")
	if w.readU(sc, w.apKey(a, "pw")) != 0 {
		t.Fatalf("p+pw %d", w.readU(sc, w.apKey(a, "pw")))
	}
	w.r3pEnter(sc, a, "A", apAns("g")) // no credits, gate off
	if w.readU(sc, w.apEKey(a, 0, "wc")) != 0 {
		t.Fatalf("wc recorded with the gate off")
	}
}

// TestR34V34PowGateOn: SetWork(5) after Freeze applies to rounds posted later; credits come only from proven
// miniblocks carrying the signer's tag (SHA3-256(SIGNER())[:8], the gt_pool tag); final miniblocks never count;
// WorkParent extends a proof to the parent; credits of the round's epoch and the one before count, older ones do not;
// an operator with C credits split over keys fields at most floor(C / pw) identities.
func TestR34V34PowGateOn(t *testing.T) {
	names := []string{"A", "B", "C", "D", "E"}
	w, sc := v34Ready(t, v34File, 8, 1, append(names, "other")...)
	tag := map[string]string{}
	for _, n := range names {
		tag[n] = w.poolTag(n)
	}
	base := r33LoadBlocks(t)[0]
	w.at(apStart)
	a0 := w.apPost(sc, apFund, apAns("g"), "s") // posted with the gate off
	w.mustFail(sc, "SetWork", "A", 0, nil, "owner only", gtU("pw", 5))
	w.mustFail(sc, "SetWork", "owner", 1, nil, "no DERO", gtU("pw", 5))
	w.mustFail(sc, "SetWork", "owner", 0, nil, "pw bound", gtU("pw", 1000001))
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 5))
	a1 := w.apPost(sc, apFund, apAns("g"), "s1")
	if w.readU(sc, w.apKey(a0, "pw")) != 0 || w.readU(sc, w.apKey(a1, "pw")) != 5 {
		t.Fatalf("p+pw snapshot: %d %d", w.readU(sc, w.apKey(a0, "pw")), w.readU(sc, w.apKey(a1, "pw")))
	}
	w.r3pEnter(sc, a0, "A", apAns("g")) // round 0 keeps its gate (off)
	cm := func(n string, a uint64) rpc.Argument {
		return gtS("commit", apAuditorCommit(apAns("g"), a, "s-"+n, w.gtAuditAddr(n)))
	}
	w.mustFail(sc, "Enter", "A", apBond+w.r3pE(sc, a1), nil, "no credits", gtU("a", a1), cm("A", a1))
	// block 151 (proven by Work) carries 5 x A, 4 x B and a final miniblock tagged A; block 150 (its parent, proven by
	// WorkParent) carries 1 x B and 8 x C
	parent := v34Block(t, base, 150, append([]string{tag["B"]}, v34Rep(tag["C"], 8)...), tag["C"], make([]byte, 32))
	child := v34Block(t, base, 151, append(v34Rep(tag["A"], 5), v34Rep(tag["B"], 4)...), tag["A"], parent.id[:])
	if err := v34Prove(w, sc, child, 151, false); err != nil {
		t.Fatalf("Work: %v", err)
	}
	if w.readU(sc, "w0_"+tag["A"]) != 5 || w.readU(sc, "w0_"+tag["B"]) != 4 {
		t.Fatalf("credits A %d B %d (the final miniblock must not count)", w.readU(sc, "w0_"+tag["A"]), w.readU(sc, "w0_"+tag["B"]))
	}
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a1), nil, gtU("a", a1), cm("A", a1))
	if w.readU(sc, w.apEKey(a1, 0, "wc")) != 5 {
		t.Fatalf("wc of A %d", w.readU(sc, w.apEKey(a1, 0, "wc")))
	}
	w.mustFail(sc, "Enter", "B", apBond+w.r3pE(sc, a1), nil, "4 < pw", gtU("a", a1), cm("B", a1))
	if err := v34Prove(w, sc, child, 151, false); err == nil {
		t.Fatalf("the same block proven twice")
	}
	if err := v34Prove(w, sc, parent, 150, true); err != nil {
		t.Fatalf("WorkParent: %v", err)
	}
	w.must(sc, "Enter", "B", apBond+w.r3pE(sc, a1), nil, gtU("a", a1), cm("B", a1))
	w.must(sc, "Enter", "C", apBond+w.r3pE(sc, a1), nil, gtU("a", a1), cm("C", a1))
	// identities: D and E hold no credits; an operator splitting its 8 C-miniblocks over C, D would field only one.
	// The owner turning the gate off afterwards does not open round a1 (its gate is the p+pw snapshot)
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 0))
	w.mustFail(sc, "Enter", "D", apBond+w.r3pE(sc, a1), nil, "no credits (round gate kept after SetWork(0))", gtU("a", a1), cm("D", a1))
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 5))
	// epoch window: a round posted in epoch 2 (h 800..1199) reads epochs 2 and 1 only: the epoch-0 credits are stale
	w.at(900)
	a2 := w.readU(sc, "na")
	w.must(sc, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 899), gtS("commit", apSponsorCommit(apAns("g"), a2, "s2")))
	w.mustFail(sc, "Enter", "C", apBond+w.r3pE(sc, a2), nil, "credits older than the window", gtU("a", a2), cm("C", a2))
	fresh := v34Block(t, base, 450, v34Rep(tag["E"], 9), tag["E"], make([]byte, 32)) // epoch 1
	if err := v34Prove(w, sc, fresh, 450, false); err != nil {
		t.Fatalf("Work 450: %v", err)
	}
	w.at(905)
	w.must(sc, "Enter", "E", apBond+w.r3pE(sc, a2), nil, gtU("a", a2), cm("E", a2))
	w.apAuditConserve(sc, "after the gated entries")
	t.Logf("PoW gate: pw 5; A 5 credits in, B 4 refused then 5 after WorkParent, D 0 refused, epoch-0 credits stale at epoch 2, E 9 (epoch 1) in")
}

// TestR34V34WorkGuards: every refusal of the proof path differs from an accepted call only in the guarded condition.
func TestR34V34WorkGuards(t *testing.T) {
	w, sc := v34Ready(t, v34File, 8, 1, "A", "other")
	base := r33LoadBlocks(t)[0]
	tg := w.poolTag("A")
	blk := v34Block(t, base, 151, v34Rep(tg, 9), tg, make([]byte, 32))
	var later crypto.Hash
	later[0] = 0x51
	try := func(h, at uint64, hx string, ntx uint64) error {
		_, _, err := w.runAt(sc, later, at, "Work", "other", 20000, gtU("h", h), gtS("hx", hx), gtU("ntx", ntx))
		return err
	}
	if try(151, 160, blk.hx, 1) == nil {
		t.Fatalf("a block that was never anchored was proven")
	}
	if _, _, err := w.runAt(sc, blk.id, 151, "Anchor", "other", 0); err != nil {
		t.Fatal(err)
	}
	tam := append([]byte{}, blk.raw...)
	tam[len(tam)-1] ^= 1
	if try(151, 160, hex.EncodeToString(tam), 1) == nil {
		t.Fatalf("tampered bytes accepted")
	}
	if try(151, 151, blk.hx, 1) == nil {
		t.Fatalf("proof in the anchored block itself accepted (h >= BLOCK_HEIGHT)")
	}
	if try(151, 160, blk.hx, 2) == nil {
		t.Fatalf("wrong tx count accepted")
	}
	if try(151, 160, blk.hx, 281) == nil {
		t.Fatalf("ntx above maxtx accepted")
	}
	wrongH := v34Block(t, base, 152, v34Rep(tg, 9), tg, make([]byte, 32)) // height fields 152, anchored as 151
	if _, _, err := w.runAt(sc, wrongH.id, 151, "Anchor", "other", 0); err != nil {
		t.Fatal(err)
	}
	if try(151, 160, wrongH.hx, 1) == nil {
		t.Fatalf("miniblocks of another height accepted")
	}
	if _, _, err := w.runAt(sc, blk.id, 151, "Anchor", "other", 0); err != nil {
		t.Fatal(err)
	}
	if err := w.callAt(sc, 160, "Work", "other", 1, gtU("h", 151), gtS("hx", blk.hx), gtU("ntx", 1)); err == nil {
		t.Fatalf("Work with a DERO deposit accepted")
	}
	if err := try(151, 160, blk.hx, 1); err != nil {
		t.Fatalf("the valid proof was refused: %v", err)
	}
	if w.readU(sc, "w0_"+tg) != 9 || w.readU(sc, "np") != 1 {
		t.Fatalf("credits %d np %d", w.readU(sc, "w0_"+tg), w.readU(sc, "np"))
	}
	if try(151, 161, blk.hx, 1) == nil {
		t.Fatalf("second proof of the same block accepted")
	}
	if _, _, err := w.runAt(sc, later, 170, "WorkParent", "other", 20000, gtU("h", 140), gtS("hx", blk.hx), gtU("ntx", 1)); err == nil {
		t.Fatalf("WorkParent without a proven child accepted")
	}
	// SetMcount: owner, simulator heights only, before the first proof
	w.at(170)
	w.mustFail(sc, "SetMcount", "owner", 0, nil, "after the first proof", gtU("n", 9))
	w2, sc2 := v34Ready(t, v34File, 8, 1, "A")
	w2.mustFail(sc2, "SetMcount", "A", 0, nil, "owner only", gtU("n", 9))
	w2.mustFail(sc2, "SetMcount", "owner", 0, nil, "n bound", gtU("n", 11))
	w2.mustFail(sc2, "SetMcount", "owner", 0, nil, "n bound", gtU("n", 0))
	w2.at(1000000)
	w2.mustFail(sc2, "SetMcount", "owner", 0, nil, "never at mainnet heights", gtU("n", 9))
	w2.at(999999)
	w2.must(sc2, "SetMcount", "owner", 0, nil, gtU("n", 9))
	t.Logf("Work guards: unanchored, tampered, h >= height, wrong ntx, ntx > maxtx, other height, DERO, double proof, orphan parent: refused")
}

// callAt is call at a chosen height (the world height is restored).
func (w *gtWorld) callAt(sc crypto.Hash, h uint64, entry, signer string, dero uint64, args ...rpc.Argument) error {
	old := w.s.height
	w.s.height = h
	defer func() { w.s.height = old }()
	return w.call(sc, entry, signer, dero, nil, args...)
}

// ---------------------------------------------------------------- invariants, unchanged paths, gas

// TestR34V34Random: random rounds (maxn, bounty, efee, honest / junk / silent mix, sponsor reveal or withhold):
// e_r = gs + efee, every paid share >= gs and == floor(b / nr), conservation after every call and nothing stuck.
func TestR34V34Random(t *testing.T) {
	rng := mrand.New(mrand.NewSource(3434))
	names := r33Names("R", 32)
	for it := 0; it < 50; it++ {
		maxn := uint64(1 + rng.Intn(32))
		b := uint64(1 + rng.Intn(300000))
		efee := uint64(1 + rng.Intn(2000))
		n := 1 + rng.Intn(int(maxn))
		w, sc := v34Ready(t, v34File, maxn, efee, append(append([]string{}, names...), "other")...)
		w.at(apStart)
		good := apAns("good")
		a := w.apPost(sc, b, good, "pepper")
		e, gs := w.r3pE(sc, a), w.readU(sc, w.apKey(a, "gs"))
		if gs != b/maxn || e != gs+efee {
			t.Fatalf("it %d: gs %d e_r %d", it, gs, e)
		}
		kind, ans := make([]int, n), make([]string, n)
		w.at(210)
		for j := 0; j < n; j++ {
			kind[j], ans[j] = rng.Intn(3), good
			if kind[j] == 1 {
				ans[j] = apAns("junk" + names[j])
			}
			w.r3pEnter(sc, a, names[j], ans[j])
			w.apAuditConserve(sc, "Enter")
		}
		if rng.Intn(4) != 0 {
			w.at(240)
			w.apSponsor(sc, a, good, "pepper")
		}
		w.at(260)
		nr := 0
		for j := 0; j < n; j++ {
			if kind[j] != 2 {
				w.apReveal(sc, a, uint64(j), names[j], ans[j])
				nr++
			}
		}
		w.at(261)
		w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
		w.apAuditConserve(sc, "Settle")
		share, paid := w.readU(sc, w.apKey(a, "share")), w.readU(sc, w.apKey(a, "nw"))
		if nr > 0 && paid > 0 && (share < gs || share != b/uint64(nr)) {
			t.Fatalf("it %d: share %d gs %d nr %d", it, share, gs, nr)
		}
		for j := 0; j < n; j++ {
			if w.readU(sc, w.apEKey(a, uint64(j), "cr")) > 0 {
				w.must(sc, "Withdraw", names[j], 0, nil, gtU("a", a), gtU("j", uint64(j)))
				w.mustFail(sc, "Withdraw", names[j], 0, nil, "twice", gtU("a", a), gtU("j", uint64(j)))
			}
		}
		if w.readU(sc, w.apKey(a, "sb")) > 0 {
			w.must(sc, "Reclaim", "owner", 0, nil, gtU("a", a))
		}
		if held := w.held(sc, crypto.ZEROHASH); held != w.readU(sc, "burned") {
			t.Fatalf("it %d: SC holds %d, burned %d", it, held, w.readU(sc, "burned"))
		}
	}
	t.Logf("v3.4: 50 random rounds, e_r = gs + efee, share >= gs and == floor(b/nr), conservation exact, nothing stuck")
}

var v34FuncRe = regexp.MustCompile(`(?ms)^Function (\w+)\(.*?^End Function\n`)

func v34Funcs(t *testing.T, src string) map[string]string {
	out := map[string]string{}
	for _, m := range v34FuncRe.FindAllStringSubmatch(src, -1) {
		out[m[1]] = m[0]
	}
	return out
}

// TestR34V34UnchangedPaths: every v3.3 function except Initialize, Post, Enter and SetParams is byte-identical in v3.4,
// so the v3.3 regression suite (TestR34R3Port*, TestR34R3RA*) still describes RevealSponsor, Reveal, Settle, Withdraw,
// Reclaim, SweepAsset, SetFees and Freeze; v3.4 adds only SetWork, SetMcount, the proof functions and the owner
// transfer. SetParams differs only in its window minimums (AUD2-05: commitw, revealw >= 10).
func TestR34V34UnchangedPaths(t *testing.T) {
	f3, f4 := v34Funcs(t, gtCodeV3(t, v33File)), v34Funcs(t, gtCodeV3(t, v34File))
	changed := map[string]bool{"Initialize": true, "Post": true, "Enter": true, "SetParams": true} // AUD2-05: SetParams
	added := map[string]bool{"SetWork": true, "SetMcount": true, "wget": true, "wcred": true, "Anchor": true, "isfinal": true,
		"hexh": true, "hx2": true, "wproc": true, "Work": true, "WorkParent": true,
		"Transfer": true, "Accept": true} // AUD1-08: gt_beacon's two-step owner transfer
	if len(f3) != 12 {
		t.Fatalf("v3.3 has %d functions", len(f3))
	}
	for k, v := range f3 {
		if changed[k] {
			if f4[k] == v {
				t.Fatalf("%s unchanged but listed as changed", k)
			}
			continue
		}
		if f4[k] != v {
			t.Fatalf("%s differs from v3.3", k)
		}
	}
	for k := range f4 {
		if _, ok := f3[k]; !ok && !added[k] {
			t.Fatalf("unexpected new function %s", k)
		}
	}
	b, _ := os.ReadFile("../gametheory/contracts/r34/gt_audit_v34.bas")
	if strings.Contains(string(b), "/*") {
		t.Fatalf("v3.4 carries a /* */ comment (GT-B80: comments go to the sidecar)")
	}
	sp := strings.Replace(f3["SetParams"], "commitw == 0 || revealw == 0", "commitw < 10 || revealw < 10", 1)
	sp = strings.Replace(sp, "35 IF bond > 1000000000000 || commitw > 1000000 || revealw > 1000000 THEN GOTO 900\n",
		"35 IF bond > 1000000000000 || commitw > 100000 || revealw > 100000 THEN GOTO 900\n36 IF commitw + revealw + revealw > 100000 THEN GOTO 900\n", 1)
	if f4["SetParams"] != sp {
		t.Fatalf("SetParams differs from v3.3 beyond the AUD2-05 window minimums and the AUD3-05 bond-lock bound")
	}
	t.Logf("v3.4: %d functions identical to v3.3, 4 changed (SetParams: window minimums and the bond-lock bound only), %d added", len(f3)-4, len(added))
}

// TestR34V34GasBudget: the worst-case Settle at maxn 32 (16 match, 16 distinct dissents) with the gate on and every
// entrant holding credits, and a full 9-credit Work proof, stay within the mainnet compute and storage limits.
func TestR34V34GasBudget(t *testing.T) {
	users := r33Names("g", 32)
	w, sc := v34Ready(t, v34File, 32, 1, append(users, "other")...)
	base := r33LoadBlocks(t)[0]
	for k := 0; k < 4; k++ { // 4 blocks x 9 non-final miniblocks: 9 distinct tags each
		tags := make([]string, 9)
		for i := range tags {
			tags[i] = w.poolTag(users[(9*k+i)%32])
		}
		blk := v34Block(t, base, uint64(140+k), tags, tags[0], make([]byte, 32))
		if err := v34Prove(w, sc, blk, uint64(140+k), false); err != nil {
			t.Fatalf("Work %d: %v", k, err)
		}
	}
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 1))
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, apFund, good, "pepper")
	for j, u := range users {
		an := apAns("d" + u)
		if j%2 == 0 {
			an = good
		}
		w.r3pEnter(sc, a, u, an)
	}
	w.at(221)
	w.apSponsor(sc, a, good, "pepper")
	w.at(241)
	for j, u := range users {
		an := apAns("d" + u)
		if j%2 == 0 {
			an = good
		}
		w.apReveal(sc, a, uint64(j), u, an)
	}
	w.at(261)
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
	w.must(sc, "Withdraw", users[0], 0, nil, gtU("a", a), gtU("j", 0))
	w.apAuditConserve(sc, "gas world")
	vGas(t, w, v34File)
	g := w.gas["proof:Work"]
	t.Logf("v3.4 Work (9 distinct tags): compute %d storage %d; Settle %v; Enter (gated) %v", g[0], g[1], w.gas[v34File+":Settle"], w.gas[v34File+":Enter"])
	if g[1] > vStorageLimit || g[0] >= vComputeLimit {
		t.Fatalf("Work gas %v above the limits", g)
	}
	v34SidecarGasCheck(t, g, w.gas[v34File+":Enter"], w.gas[v34File+":Settle"]) // AUD3-03: the sidecar states these numbers
	_ = fmt.Sprintf
}

// ---------------------------------------------------------------- sim pre-flight (record)

// TestR34V34SimPreflight: the main flow of v3.4 on the in-process DVM chain (the TestR34PoolV4SimPreflight precedent;
// the private gt-simulator chain needs miners, which this workstream does not start): capped install, setup,
// round 0 with the gate off (4 auditors match: VERIFIED), SetWork(3) after Freeze, Anchor + Work + WorkParent of two
// blocks carrying the auditors' tags, round 1 with the gate on (m5 refused at 1 credit, m4 refused at 2 and admitted
// after WorkParent adds 1; m4 reveals junk: disp 1, nd 1 of nr 3), round 2 with a planted wrong sponsor answer (every
// revealer dissents: the bounty burned, SPONSOR-WRONG). Every Withdraw and conservation after each step. With
// GT_V34_PREFLIGHT_OUT=<file> the record is written (labels and counts only; storage strings hex-encoded as GetSC
// returns them, no signer key, address or 16-hex tag), checked by harness/kat/test_gt_audit_v34_r34.py A7.
func TestR34V34SimPreflight(t *testing.T) {
	names := []string{"m2", "m3", "m4", "m5"}
	w := gtNew(t, append([]string{"owner", "other"}, names...)...)
	w.at(100)
	scid, _, gsInstall, err := gtInstallCapped(w.s, gtCodeV3(t, v34File), w.addr["owner"])
	if err != nil {
		t.Fatal(err)
	}
	w.owners[scid] = v34File
	sc := scid
	const maxn, efee, bounty = 8, 100, 15000
	w.must(sc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", maxn))
	w.must(sc, "SetFees", "owner", 0, nil, gtU("efee", efee))
	w.must(sc, "Freeze", "owner", 0, nil)
	good, wrong := apAns("truth"), apAns("planted-wrong")
	type entry struct {
		Label string `json:"label"`
		Ans   string `json:"answer"`
		Gate  string `json:"gate"`
		Wc    uint64 `json:"wc"`
	}
	var rounds []map[string]interface{}
	play := func(start uint64, sAns string, plan []entry) uint64 {
		w.at(start)
		a := w.readU(sc, "na")
		w.must(sc, "Post", "owner", bounty, nil, gtU("task", 1), gtU("from", 50), gtU("upto", start-1), gtS("commit", apSponsorCommit(sAns, a, "salt")))
		w.apAuditConserve(sc, "Post")
		e := w.r3pE(sc, a)
		var in []string
		for i := range plan {
			en := &plan[i]
			an := good
			if en.Ans == "junk" {
				an = apAns("junk-" + en.Label)
			}
			err := w.call(sc, "Enter", en.Label, apBond+e, nil, gtU("a", a), gtS("commit", apAuditorCommit(an, a, "s-"+en.Label, w.gtAuditAddr(en.Label))))
			if (err == nil) != (en.Gate == "in") {
				t.Fatalf("round %d %s: Enter err %v, want %s", a, en.Label, err, en.Gate)
			}
			if err == nil {
				in = append(in, en.Label)
				en.Wc = w.readU(sc, w.apEKey(a, uint64(len(in)-1), "wc"))
			}
			w.apAuditConserve(sc, "Enter")
		}
		w.at(start + 21)
		w.apSponsor(sc, a, sAns, "salt")
		w.at(start + 41)
		for j, nm := range in {
			an := good
			for _, en := range plan {
				if en.Label == nm && en.Ans == "junk" {
					an = apAns("junk-" + nm)
				}
			}
			w.apReveal(sc, a, uint64(j), nm, an)
		}
		w.at(start + 61)
		w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
		w.apAuditConserve(sc, "Settle")
		for j, nm := range in {
			if w.readU(sc, w.apEKey(a, uint64(j), "cr")) > 0 {
				w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)))
				w.apAuditConserve(sc, "Withdraw")
			}
		}
		rounds = append(rounds, map[string]interface{}{"round": a, "plan": plan, "sponsor_planted_wrong": sAns != good})
		return a
	}
	all := func(gate string) []entry {
		out := []entry{}
		for _, n := range names {
			out = append(out, entry{Label: n, Ans: "good", Gate: gate})
		}
		return out
	}
	a0 := play(200, good, all("in"))
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 3))
	base := r33LoadBlocks(t)[0]
	tg := map[string]string{}
	for _, n := range names {
		tg[n] = w.poolTag(n)
	}
	parent := v34Block(t, base, 290, append([]string{tg["m4"]}, v34Rep("", 8)...), tg["m4"], make([]byte, 32))
	child := v34Block(t, base, 291, append(append(append(v34Rep(tg["m2"], 3), v34Rep(tg["m3"], 3)...), v34Rep(tg["m4"], 2)...), tg["m5"]), tg["m2"], parent.id[:])
	if err := v34Prove(w, sc, child, 291, false); err != nil {
		t.Fatalf("Work: %v", err)
	}
	w.at(300)
	a1 := w.readU(sc, "na")
	w.must(sc, "Post", "owner", bounty, nil, gtU("task", 1), gtU("from", 50), gtU("upto", 299), gtS("commit", apSponsorCommit(good, a1, "salt")))
	e1 := w.r3pE(sc, a1)
	if w.call(sc, "Enter", "m4", apBond+e1, nil, gtU("a", a1), gtS("commit", apSha("x"))) == nil {
		t.Fatalf("m4 entered with 2 credits")
	}
	if err := v34Prove(w, sc, parent, 290, true); err != nil {
		t.Fatalf("WorkParent: %v", err)
	}
	// round a1 (nobody entered: m4 was refused at 2 credits) settles on path 0: the bounty goes back to the sponsor
	w.at(361)
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a1))
	w.must(sc, "Reclaim", "owner", 0, nil, gtU("a", a1))
	w.apAuditConserve(sc, "path 0")
	r1 := play(400, good, []entry{{"m2", "good", "in", 0}, {"m3", "good", "in", 0}, {"m4", "junk", "in", 0}, {"m5", "good", "refused", 0}})
	r2 := play(500, wrong, []entry{{"m2", "good", "in", 0}, {"m3", "good", "in", 0}, {"m4", "good", "in", 0}})
	if w.readU(sc, w.apKey(r1, "disp")) != 1 || w.readU(sc, w.apKey(r1, "nd")) != 1 || w.readU(sc, w.apKey(r1, "nr")) != 3 ||
		w.readU(sc, w.apKey(r2, "nw")) != 0 || w.readU(sc, w.apKey(r2, "mode")) != 1 || w.readU(sc, w.apKey(a0, "nw")) != 4 {
		t.Fatalf("pre-flight outcomes unexpected")
	}
	// storage as GetSC returns it (string values hex), without signer-bound keys
	store := map[string]interface{}{}
	keys := []string{"na", "ver", "pw", "pwin", "efee", "maxn", "bond", "burned", "np", "mcount"}
	for a := uint64(0); a < w.readU(sc, "na"); a++ {
		for _, k := range []string{"task", "from", "upto", "fund", "bounty", "efee", "gs", "pw", "start", "n", "nr", "st", "mode", "nw",
			"nd", "disp", "pool", "share", "rem", "forf", "sb", "sbx", "sa", "win"} {
			keys = append(keys, w.apKey(a, k))
		}
		for j := uint64(0); j < 8; j++ {
			for _, k := range []string{"v", "ans", "cr", "x", "wc"} {
				keys = append(keys, w.apEKey(a, j, k))
			}
		}
	}
	for _, k := range keys {
		switch v := w.read(sc, k).(type) {
		case uint64:
			store[k] = v
		case string:
			store[k] = hex.EncodeToString([]byte(v))
		}
	}
	credits := map[string]uint64{}
	for _, n := range names {
		credits[n], _ = w.vOptU(sc, "w0_"+tg[n])
	}
	rec := map[string]interface{}{"kind": "gt_audit_v34_sim_preflight", "network": "sim (DVM simulator, dvm/r34_gt_audit_v34_test.go)",
		"source": "gametheory/contracts/r34/gt_audit_v34.bas", "install_storage_gas": gsInstall, "params": map[string]uint64{
			"maxn": maxn, "efee": efee, "bond": apBond, "bounty": bounty, "pw_after_round0": 3},
		"truth_hex": hex.EncodeToString([]byte(good)), "rounds": rounds, "path0_round": a1, "credits_by_label": credits, "storage": store,
		"sc_balance": w.held(sc, crypto.ZEROHASH), "expect": map[string]string{apU(a0): "VERIFIED", apU(r1): "VERIFIED", apU(r2): "SPONSOR-WRONG", apU(a1): "UNVERIFIABLE"}}
	b, _ := json.MarshalIndent(rec, "", " ")
	for _, n := range names {
		if strings.Contains(string(b), tg[n]) || strings.Contains(string(b), w.gtAuditAddr(n)) {
			t.Fatalf("the record holds a full tag or an address")
		}
	}
	if out := os.Getenv("GT_V34_PREFLIGHT_OUT"); out != "" {
		if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("pre-flight: rounds %d (gate off), %d (gate on, disp 1 nd 1), %d (planted wrong), %d (path 0); install storage %d; credits %v; SC holds %d = burned %d",
		a0, r1, r2, a1, gsInstall, credits, w.held(sc, crypto.ZEROHASH), w.readU(sc, "burned"))
}
