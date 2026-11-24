package dvm

// R34 closure round 2, independent audit round 3 of gt_audit v3.4 (gametheory/contracts/r34/gt_audit_v34.bas, a NEW
// undeployed SCID). The auditor's proofs of concept (scratchpad r34c_audit_audit_r3_test.go), turned into regression
// tests (D-21 non-consensus, tests only). Helpers are prefixed "ar3x" so they cannot collide.
//
//   AUD3-01 ACCEPTED (contract) / FIXED (tooling)  a v3.3 round's raw digest stays on chain for good; the v3.4 contract
//                     cannot read another SC's storage (dvm_functions.go Load reads the executing SCID only), so it
//                     cannot refuse a reused (task, from, upto). Bound: the copier is paid exactly the computing
//                     auditor's credit, never more, and conservation holds. Fix: gt_cycle refuses such a Post
//                     (gtlib.audit_revealed_triples, KAT IG4 and A13)
//   AUD3-02 FIXED     Accept by a key that already is or was the owner does not append o<k> / bump no (Accept 41)
//   AUD3-03 FIXED     the sidecar's gas figures are checked against the measurement (ar3xSidecarGas, TestR34V34GasBudget)
//   AUD3-04 ACCEPTED  DVM limit: an anonymous tx that reverts loses its value (transaction_execute.go is_zero_signer_revert);
//                     bound: every v3.4 entrypoint except Post / Enter refuses any value, Post / Enter refuse an
//                     anonymous signer, so the contract never keeps a cent of it; with value 0 the permissionless paths work
//   AUD3-05 FIXED     SetParams 35-36: commitw, revealw <= 100,000 and commitw + 2 * revealw <= 100,000 (the bond lock)

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/graviton"
	"golang.org/x/crypto/blake2s"
)

// AUD3-01: the auditor's PoC, kept as the bound of the contract-level limit.
func TestR34CAuditR3V33DigestUnlocksV34(t *testing.T) {
	w := gtNew(t, "owner", "H", "H2", "L", "other")
	w.at(100)
	sc33 := w.apInstall(v33File, "owner")
	w.must(sc33, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", 8))
	w.must(sc33, "Freeze", "owner", 0, nil)
	sc34 := w.apInstall(v34File, "owner")
	w.must(sc34, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", 8))
	w.must(sc34, "Freeze", "owner", 0, nil)

	digest := apAns("task1-150-199") // the raw task digest of (task 1, from 150, upto 199)
	w.at(apStart)                    // v3.3 round over (1, 150, 199): windows 200..260, settled at 261
	a33 := w.apPost(sc33, apFund, digest, "pepper")
	w.at(205)
	w.r3pEnter(sc33, a33, "H", digest)
	w.at(221)
	w.apSponsor(sc33, a33, digest, "pepper")
	w.at(241)
	w.apReveal(sc33, a33, 0, "H", digest)
	w.at(261)
	w.must(sc33, "Settle", "other", 0, nil, gtU("a", a33))
	pub := w.read(sc33, w.apKey(a33, "sa")).(string)
	if pub != digest {
		t.Fatalf("v3.3 a0_sa is not the raw digest")
	}
	// v3.4 round over the SAME triple, posted at 5,000: no window overlaps the v3.3 round
	w.at(5000)
	a34 := w.readU(sc34, "na")
	bound := ra1xBind(digest, sc34.String(), a34)
	w.must(sc34, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 199), gtS("commit", apSponsorCommit(bound, a34, "salt34")))
	copied := ra1xBind(pub, sc34.String(), a34) // L never computes the task
	w.at(5005)
	w.r3pEnter(sc34, a34, "L", copied)
	w.r3pEnter(sc34, a34, "H2", bound)
	w.at(5021)
	w.must(sc34, "RevealSponsor", "owner", 0, nil, gtU("a", a34), gtS("answer", bound), gtS("salt", "salt34"))
	w.at(5041)
	w.apReveal(sc34, a34, 0, "L", copied)
	w.apReveal(sc34, a34, 1, "H2", bound)
	w.at(5061)
	w.must(sc34, "Settle", "other", 0, nil, gtU("a", a34))
	crL, crH := w.readU(sc34, w.apEKey(a34, 0, "cr")), w.readU(sc34, w.apEKey(a34, 1, "cr"))
	if w.readU(sc34, w.apKey(a34, "nw")) != 2 || w.readU(sc34, w.apKey(a34, "disp")) != 0 || crL != crH || crL != apBond+apFund/2 {
		t.Fatalf("copier: nw %d disp %d crL %d crH %d", w.readU(sc34, w.apKey(a34, "nw")), w.readU(sc34, w.apKey(a34, "disp")), crL, crH)
	}
	w.apAuditConserve(sc34, "v3.4 after the copied round")
	// the bound: v3.4 has no key that names the v3.3 SCID or its round (it cannot read it), so the copy is undetectable
	// on chain and is paid exactly one matcher's share, never more
	if crL > crH {
		t.Fatalf("copier paid more than the computing auditor")
	}
	t.Logf("AUD3-01 bound: v3.3 settled at 261 left its raw digest; a v3.4 round over the same triple at 5,000 pays the copier %d = the computing auditor %d (one share, conservation holds); refused by gt_cycle before Post", crL, crH)
}

// ar3xOwnerHistory runs Transfer(owner) + Accept(owner), then owner -> next -> owner, on src.
func ar3xOwnerHistory(t *testing.T, src string) (noSelf uint64, o1Self interface{}, noBack uint64, owner interface{}) {
	t.Helper()
	w, sc := ar2xReady(t, src, 8, 1, "next")
	w.must(sc, "Transfer", "owner", 0, nil, gtS("a", w.addr["owner"].String()))
	w.must(sc, "Accept", "owner", 0, nil)
	noSelf, o1Self = w.readU(sc, "no"), w.read(sc, "o1")
	w.must(sc, "Transfer", "owner", 0, nil, gtS("a", w.addr["next"].String()))
	w.must(sc, "Accept", "next", 0, nil)
	w.must(sc, "Transfer", "next", 0, nil, gtS("a", w.addr["owner"].String()))
	w.must(sc, "Accept", "owner", 0, nil)
	if pend := w.read(sc, "pend"); pend != nil {
		t.Fatalf("pend not deleted")
	}
	return noSelf, o1Self, w.readU(sc, "no"), w.read(sc, "owner")
}

// AUD3-02 FIXED: o<k> / no list each key ONCE, in the order it first became owner.
func TestR34CAuditR3TransferToSelf(t *testing.T) {
	src := gtCodeV3(t, v34File)
	w0 := gtNew(t, "owner", "next")
	own, nxt := string(w0.addr["owner"].Compressed()), string(w0.addr["next"].Compressed())
	noSelf, o1, noBack, owner := ar3xOwnerHistory(t, src)
	if noSelf != 1 || o1 != nil || noBack != 2 || owner != own {
		t.Fatalf("v3.4: self accept no %d o1 %v; owner -> next -> owner no %d owner moved %v", noSelf, o1 != nil, noBack, owner == own)
	}
	w, sc := ar2xReady(t, src, 8, 1, "next")
	w.must(sc, "Transfer", "owner", 0, nil, gtS("a", w.addr["next"].String()))
	w.must(sc, "Accept", "next", 0, nil)
	if w.read(sc, "o0") != own || w.read(sc, "o1") != nxt || w.readU(sc, "no") != 2 || w.readU(sc, "ow"+nxt) != 1 {
		t.Fatalf("a new key is no longer recorded")
	}
	// the old code (line 41 removed) reproduces the PoC: o0 = o1 = owner, no = 2
	anchor := "41 IF EXISTS(\"ow\" + SIGNER()) == 1 THEN GOTO 50\n"
	if strings.Count(src, anchor) != 1 {
		t.Fatalf("mutation anchor")
	}
	noSelf, o1, noBack, _ = ar3xOwnerHistory(t, strings.Replace(src, anchor, "", 1))
	if noSelf != 2 || o1 != own || noBack != 4 {
		t.Fatalf("premise: the unfixed Accept should duplicate the history (no %d, back %d)", noSelf, noBack)
	}
	t.Logf("AUD3-02 FIXED: Transfer(owner)+Accept(owner) leaves no 1 (was 2, o0 = o1); owner -> next -> owner gives no 2 (was 4); a new key still appends")
}

// ar3xSidecarGas checks the sidecar's measured-gas sentence against the run: Work compute / storage, gated Enter and
// Settle at maxn 32. AUD3-03: the figure had drifted (598,800 / 284 against a measured 627,000 / 317).
func ar3xSidecarGas(md string, work, enter, settle [2]uint64) error {
	re := regexp.MustCompile(`Work with 9 distinct tags: compute ([0-9,]+) = [0-9.]+ %, storage ([0-9,]+); gated Enter ([0-9,]+) /\s+([0-9,]+); Settle at maxn 32 ([0-9,]+) / ([0-9,]+)\)`)
	m := re.FindStringSubmatch(md)
	if m == nil {
		return fmt.Errorf("sidecar gas sentence not found")
	}
	n := make([]uint64, 6)
	for i := range n {
		v, err := strconv.ParseUint(strings.ReplaceAll(m[i+1], ",", ""), 10, 64)
		if err != nil {
			return err
		}
		n[i] = v
	}
	want := []uint64{work[0], work[1], enter[0], enter[1], settle[0], settle[1]}
	for i := range n {
		if n[i] != want[i] {
			return fmt.Errorf("sidecar figure %d is %d, measured %d", i, n[i], want[i])
		}
	}
	return nil
}

// v34SidecarGasCheck is called by TestR34V34GasBudget with its measurement; it also proves the check would have
// caught the stale figure (the planted old sentence must fail).
func v34SidecarGasCheck(t *testing.T, work, enter, settle [2]uint64) {
	t.Helper()
	b, err := os.ReadFile("../gametheory/contracts/r34/gt_audit_v34.md")
	if err != nil {
		t.Fatal(err)
	}
	if err := ar3xSidecarGas(string(b), work, enter, settle); err != nil {
		t.Fatalf("AUD3-03: %v", err)
	}
	stale := fmt.Sprintf("(Work with 9 distinct tags: compute %s = 37.2 %%, storage %s; gated Enter 598,800 /\n284; Settle at maxn 32 %s / %s).",
		r34Comma(work[0]), r34Comma(work[1]), r34Comma(settle[0]), r34Comma(settle[1]))
	if ar3xSidecarGas(stale, work, enter, settle) == nil {
		t.Fatalf("AUD3-03: the check accepts the stale 598,800 / 284 figure")
	}
}

func r34Comma(v uint64) string {
	s := strconv.FormatUint(v, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// AUD3-04 ACCEPTED (DVM limit) with a bound. Every v3.4 entrypoint except Post and Enter refuses a DERO value from
// any caller; Post (owner) and Enter (IS_ADDRESS_VALID) refuse the anonymous zero signer. So a value-carrying
// anonymous call always reverts and the contract keeps nothing of it (the SC balance and its state do not move); the
// loss is the sender's value, which the DVM destroys outside the contract. With value 0 the anonymous permissionless
// paths (Anchor, Settle) work.
func TestR34CAuditR3AnonValueRefused(t *testing.T) {
	w, sc := v34Ready(t, v34File, 8, 1, "A", "other")
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, apFund, good, "pepper")
	w.at(205)
	w.r3pEnter(sc, a, "A", good)
	state := func() string {
		return fmt.Sprintf("%d|%v|%v|%v|%v|%v", w.held(sc, crypto.ZEROHASH), w.read(sc, "na"), w.read(sc, "burned"),
			w.read(sc, "np"), w.read(sc, w.apKey(a, "n")), w.read(sc, w.apKey(a, "st")))
	}
	tried := map[string]bool{}
	try := func(h uint64, entry string, dero uint64, args ...interface{}) {
		t.Helper()
		tried[entry] = true
		w.at(h)
		before := state()
		if !ar3xAnonRevert(t, w, sc, entry, dero, ar3xArgs(args)...) {
			t.Fatalf("anonymous %s with %d DERO did not take the zero-signer revert path", entry, dero)
		}
		if after := state(); after != before {
			t.Fatalf("anonymous %s with %d DERO reverted but the SC moved: %s -> %s", entry, dero, before, after)
		}
	}
	const v = 777
	try(206, "Anchor", v)
	try(206, "Work", v, "h", uint64(150), "hx", "00", "ntx", uint64(1))
	try(206, "WorkParent", v, "h", uint64(150), "hx", "00", "ntx", uint64(1))
	try(206, "Enter", w.readU(sc, w.apKey(a, "efee"))+apBond, "a", a, "commit", strings.Repeat("ab", 32))
	try(206, "Post", apFund, "task", uint64(1), "from", uint64(1), "upto", uint64(2), "commit", strings.Repeat("ab", 32))
	try(221, "RevealSponsor", v, "a", a, "answer", good, "salt", "pepper")
	try(241, "Reveal", v, "a", a, "j", uint64(0), "answer", good, "salt", "s")
	try(261, "Settle", v, "a", a)
	try(261, "Withdraw", v, "a", a, "j", uint64(0))
	try(261, "Reclaim", v, "a", a)
	try(261, "SetWork", v, "pw", uint64(1))
	try(261, "SetMcount", v, "n", uint64(5))
	try(261, "Transfer", v, "a", w.addr["other"].String())
	try(261, "Accept", v)
	try(261, "SetParams", v, "bond", uint64(1), "commitw", uint64(10), "revealw", uint64(10), "maxn", uint64(8))
	try(261, "SetFees", v, "efee", uint64(1))
	try(261, "Freeze", v)
	try(261, "SweepAsset", v, "scidhex", strings.Repeat("11", 32), "amount", uint64(1))
	try(261, "Initialize", v)
	for k := range v34Funcs(t, gtCodeV3(t, v34File)) {
		if k[0] >= 'A' && k[0] <= 'Z' && !tried[k] {
			t.Fatalf("exported %s not covered", k)
		}
	}
	// value 0: the anonymous keeper paths work
	w.at(262)
	if err := w.callAnon(sc, "Anchor", 0); err != nil {
		t.Fatalf("anonymous Anchor with 0: %v", err)
	}
	if err := w.callAnon(sc, "Settle", 0, gtU("a", a)); err != nil {
		t.Fatalf("anonymous Settle with 0: %v", err)
	}
	if w.readU(sc, w.apKey(a, "st")) != 1 {
		t.Fatalf("not settled")
	}
	w.must(sc, "Reclaim", "owner", 0, nil, gtU("a", a)) // nobody revealed: path 0, the bounty back to the sponsor
	w.apAuditConserve(sc, "after the anonymous calls")
	t.Logf("AUD3-04 bound: all 19 exported functions (Initialize included) refuse an anonymous value-carrying call and the SC keeps nothing (balance, na, burned, np, n, st unchanged); anonymous Anchor / Settle with 0 work")
}

// ar3xZeroKeyhash is blockchain/sc_revert_log.go zero_signer_keyhash: graviton keys a leaf by blake2s-256 of the key.
var ar3xZeroKeyhash = func() string {
	var zero [33]byte
	h := blake2s.Sum256(zero[:])
	return hex.EncodeToString(h[:])
}()

// ar3xAnonRevert runs an anonymous value-carrying call. True only when the SC refused it and the refund then failed
// exactly as on chain: dvm.ErrorRevert looks up the all-zero signer and graviton answers not-found for its keyhash,
// the panic that process_transaction_sc recovers as is_zero_signer_revert (fee kept, value destroyed). A call the SC
// accepted returns false (it would have kept the value).
func ar3xAnonRevert(t *testing.T, w *gtWorld, sc crypto.Hash, entry string, dero uint64, args ...rpc.Argument) (zeroRevert bool) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			err, ok := r.(error)
			zeroRevert = ok && errors.Is(err, graviton.ErrNotFound) && strings.Contains(err.Error(), "keyhash "+ar3xZeroKeyhash)
			if !zeroRevert {
				t.Fatalf("anonymous %s: unexpected panic %v", entry, r)
			}
		}
	}()
	err := w.callAnon(sc, entry, dero, args...)
	if err == nil {
		return false
	}
	t.Fatalf("anonymous %s with %d DERO reverted without reaching the refund (err %v)", entry, dero, err)
	return false
}

// ar3xArgs turns name, value pairs into DVM arguments (uint64 or string).
func ar3xArgs(kv []interface{}) (out []rpc.Argument) {
	for i := 0; i+1 < len(kv); i += 2 {
		n := kv[i].(string)
		switch v := kv[i+1].(type) {
		case uint64:
			out = append(out, gtU(n, v))
		case string:
			out = append(out, gtS(n, v))
		}
	}
	return out
}

// AUD3-05 FIXED: windows each <= 100,000 and the bond lock commitw + 2 * revealw <= 100,000 blocks (about 21 days at
// 18.5 s per block); v3.3 accepted 1,000,000 each (3,000,000 blocks of lock).
func TestR34CAuditR3WindowLockBound(t *testing.T) {
	w := gtNew(t, "owner", "A", "other")
	w.at(100)
	s3 := w.apInstall(v33File, "owner")
	w.must(s3, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 1000000), gtU("revealw", 1000000), gtU("maxn", 8)) // premise
	src := gtCodeV3(t, v34File)
	s4 := w.apInstall(v34File, "owner")
	for _, c := range [][2]uint64{{1000000, 1000000}, {100001, 10}, {10, 100001}, {99980, 11}, {60000, 20001}, {10, 1 << 63}, {1 << 63, 10}, {33334, 33334}} {
		w.mustFail(s4, "SetParams", "owner", 0, nil, "bond lock above 100,000", gtU("bond", apBond), gtU("commitw", c[0]), gtU("revealw", c[1]), gtU("maxn", 8))
	}
	w.must(s4, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 60000), gtU("revealw", 20000), gtU("maxn", 8))
	w.must(s4, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 99980), gtU("revealw", 10), gtU("maxn", 8))
	w.must(s4, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 10), gtU("revealw", 49995), gtU("maxn", 8))
	w.must(s4, "Freeze", "owner", 0, nil)
	// the measured lock at the bound: Enter at start, Settle refused through start + 100,000, Withdraw right after
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(s4, apFund, good, "pepper")
	w.r3pEnter(s4, a, "A", good)
	w.at(apStart + 11)
	w.apSponsor(s4, a, good, "pepper")
	w.at(apStart + 10 + 49995 + 1)
	w.apReveal(s4, a, 0, "A", good)
	w.at(apStart + 100000)
	w.mustFail(s4, "Settle", "other", 0, nil, "inside the lock", gtU("a", a))
	w.mustFail(s4, "Withdraw", "A", 0, nil, "before Settle", gtU("a", a), gtU("j", 0))
	w.at(apStart + 100001)
	w.must(s4, "Settle", "other", 0, nil, gtU("a", a))
	w.must(s4, "Withdraw", "A", 0, nil, gtU("a", a), gtU("j", 0))
	w.apAuditConserve(s4, "lock bound")
	// the old line 35 (1,000,000 each, no sum) accepts the v3.3 premise again
	n35 := "35 IF bond > 1000000000000 || commitw > 100000 || revealw > 100000 THEN GOTO 900\n36 IF commitw + revealw + revealw > 100000 THEN GOTO 900\n"
	if strings.Count(src, n35) != 1 {
		t.Fatalf("mutation anchor")
	}
	m, msc := ar2xReadyNoFreeze(t, strings.Replace(src, n35, "35 IF bond > 1000000000000 || commitw > 1000000 || revealw > 1000000 THEN GOTO 900\n", 1))
	m.must(msc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 1000000), gtU("revealw", 1000000), gtU("maxn", 8))
	// and without line 36 alone the per-window cap leaves a 300,000-block lock
	m2, msc2 := ar2xReadyNoFreeze(t, strings.Replace(src, "36 IF commitw + revealw + revealw > 100000 THEN GOTO 900\n", "", 1))
	m2.must(msc2, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 100000), gtU("revealw", 100000), gtU("maxn", 8))
	t.Logf("AUD3-05 FIXED: v3.3 stores 1,000,000 / 1,000,000 (premise); v3.4 refuses every lock above 100,000 (overflow inputs included), stores 60,000/20,000, 99,980/10, 10/49,995; Settle refused at start + 100,000, allowed at + 100,001; the old line 35 and a missing line 36 re-open it")
}

// ar2xReadyNoFreeze installs src capped, without SetParams or Freeze.
func ar2xReadyNoFreeze(t *testing.T, src string) (*gtWorld, crypto.Hash) {
	t.Helper()
	w := gtNew(t, "owner")
	w.at(100)
	sc, _, _, err := gtInstallCapped(w.s, src, w.addr["owner"])
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	w.owners[sc] = v34File
	return w, sc
}
