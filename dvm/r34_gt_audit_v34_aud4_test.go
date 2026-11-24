package dvm

// r34d independent audit round 1 of gt_audit v3.4 (R4D-01..05): the raw-digest (v3.3) storage shapes the tooling
// guard must refuse, and the bound on what a copier gets when a v3.4 round reuses such a triple. The contract part is
// a DVM limit (no cross-SC read, AUD3-01); the guard is playbooks/gtlib.py audit_revealed_triples (every POSTED
// triple) + gt_cycle.v33_revealed (every mainnet raw-digest deployment). Each test writes / checks the GetSC-shaped
// dump it produces against harness/runtime/r34d_audit_raw_digest_dumps.json, which KAT A14 feeds to the guard.

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

const r4dFixture = "../harness/runtime/r34d_audit_raw_digest_dumps.json"

func r4dSetup(t *testing.T, names ...string) (*gtWorld, crypto.Hash, crypto.Hash) {
	w := gtNew(t, names...)
	w.at(100)
	sc33 := w.apInstall(v33File, "owner")
	w.must(sc33, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", 8))
	w.must(sc33, "Freeze", "owner", 0, nil)
	sc34 := w.apInstall(v34File, "owner")
	w.must(sc34, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", 8))
	w.must(sc34, "Freeze", "owner", 0, nil)
	return w, sc33, sc34
}

func r4dHex(s string) string {
	const d = "0123456789abcdef"
	r := make([]byte, 0, 2*len(s))
	for i := 0; i < len(s); i++ {
		r = append(r, d[s[i]>>4], d[s[i]&15])
	}
	return string(r)
}

// r4dCheckDump builds the GetSC-shaped stringkeys of keys in sc (strings hex of their bytes, as DERO.GetSC returns
// them; uint64 as numbers) and requires it to equal fixture[name]. R4D_WRITE_FIXTURE=1 rewrites that entry instead.
func r4dCheckDump(t *testing.T, w *gtWorld, sc crypto.Hash, name string, keys ...string) {
	t.Helper()
	got := map[string]interface{}{}
	for _, k := range keys {
		switch v := w.read(sc, k).(type) {
		case uint64:
			got[k] = float64(v)
		case string:
			got[k] = r4dHex(v)
		}
	}
	all := map[string]map[string]interface{}{}
	if b, err := os.ReadFile(r4dFixture); err == nil {
		_ = json.Unmarshal(b, &all)
	}
	if os.Getenv("R4D_WRITE_FIXTURE") == "1" {
		all[name] = got
		b, _ := json.MarshalIndent(all, "", " ")
		if err := os.WriteFile(r4dFixture, append(b, '\n'), 0o644); err != nil {
			t.Fatalf("fixture write: %v", err)
		}
		return
	}
	if !reflect.DeepEqual(all[name], got) {
		t.Fatalf("dump %s differs from %s: got %v, fixture %v", name, r4dFixture, got, all[name])
	}
}

// R4D-01: the v3.3 sponsor withholds (mode 2): the computing auditor's raw digest is public in a0_0_ans and a0_sa
// never exists. The dump has a0_task / from / upto, so the guard (every posted triple) refuses it (KAT A14). Bound if
// the guard is bypassed: a later v3.4 round over the triple pays the copier exactly one matcher share plus its bond,
// the same as the computing auditor, never more; disp 0; conservation holds; the loss is the sponsor's.
func TestR34DAuditR1V33AuditorAnsUnlocksV34(t *testing.T) {
	w, sc33, sc34 := r4dSetup(t, "owner", "H", "H2", "L", "other")
	digest := apAns("task1-150-199")
	w.at(apStart)
	a33 := w.apPost(sc33, apFund, digest, "pepper")
	w.at(205)
	w.r3pEnter(sc33, a33, "H", digest)
	w.at(241) // the sponsor never reveals (mode 2)
	w.apReveal(sc33, a33, 0, "H", digest)
	w.at(261)
	w.must(sc33, "Settle", "other", 0, nil, gtU("a", a33))
	if w.read(sc33, w.apKey(a33, "sa")) != nil {
		t.Fatalf("premise: a0_sa exists")
	}
	pub, _ := w.read(sc33, w.apEKey(a33, 0, "ans")).(string)
	if pub != digest || w.readU(sc33, w.apKey(a33, "mode")) != 2 {
		t.Fatalf("premise: a0_0_ans is not the raw digest / mode not 2")
	}
	r4dCheckDump(t, w, sc33, "auditor_ans", "na", "a0_task", "a0_from", "a0_upto", "a0_0_ans", "a0_sa", "a0_mode", "a0_st")
	w.at(5000)
	a34 := w.readU(sc34, "na")
	bound := ra1xBind(digest, sc34.String(), a34)
	w.must(sc34, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 199), gtS("commit", apSponsorCommit(bound, a34, "salt34")))
	copied := ra1xBind(pub, sc34.String(), a34)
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
	if crL != crH || crL != apBond+apFund/2 || w.readU(sc34, w.apKey(a34, "disp")) != 0 {
		t.Fatalf("bound: copier %d, computing auditor %d, want both %d, disp 0", crL, crH, apBond+apFund/2)
	}
	w.apAuditConserve(sc34, "R4D-01 copy")
	t.Logf("R4D-01 bound: mode-2 v3.3 leaves the digest in a0_0_ans only; a v3.4 copier gets %d = computing auditor %d (one share + bond); guard refuses the posted triple", crL, crH)
}

// R4D-02: the v3.3 round is POSTED but unrevealed when the v3.4 round is posted (no a0_sa, st 0); its RevealSponsor
// lands inside the v3.4 commit window. The dump has a0_task, so the guard refuses the triple at the v3.4 Post. Bound
// if bypassed: the copier is paid one share plus its bond, equal to the computing auditor; conservation holds.
func TestR34DAuditR1V33InFlightUnlocksV34(t *testing.T) {
	w, sc33, sc34 := r4dSetup(t, "owner", "H", "H2", "L", "other")
	digest := apAns("task1-150-199")
	w.at(apStart)
	a33 := w.apPost(sc33, apFund, digest, "pepper")
	w.at(205)
	w.r3pEnter(sc33, a33, "H", digest)
	w.at(206)
	if w.read(sc33, w.apKey(a33, "sa")) != nil {
		t.Fatalf("premise: a0_sa exists before the reveal window")
	}
	r4dCheckDump(t, w, sc33, "in_flight", "na", "a0_task", "a0_from", "a0_upto", "a0_sa", "a0_st")
	a34 := w.readU(sc34, "na")
	bound := ra1xBind(digest, sc34.String(), a34)
	w.must(sc34, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 199), gtS("commit", apSponsorCommit(bound, a34, "salt34")))
	w.r3pEnter(sc34, a34, "H2", bound)
	w.at(221) // v3.3 sponsor window 221..240; the v3.4 commit window is open until 226
	w.apSponsor(sc33, a33, digest, "pepper")
	pub := w.read(sc33, w.apKey(a33, "sa")).(string)
	copied := ra1xBind(pub, sc34.String(), a34)
	w.at(222)
	w.r3pEnter(sc34, a34, "L", copied)
	w.at(227)
	w.must(sc34, "RevealSponsor", "owner", 0, nil, gtU("a", a34), gtS("answer", bound), gtS("salt", "salt34"))
	w.at(247)
	w.apReveal(sc34, a34, 0, "H2", bound)
	w.apReveal(sc34, a34, 1, "L", copied)
	w.at(267)
	w.must(sc34, "Settle", "other", 0, nil, gtU("a", a34))
	crH, crL := w.readU(sc34, w.apEKey(a34, 0, "cr")), w.readU(sc34, w.apEKey(a34, 1, "cr"))
	if crL != crH || crL != apBond+apFund/2 {
		t.Fatalf("bound: copier %d, computing auditor %d, want both %d", crL, crH, apBond+apFund/2)
	}
	w.apAuditConserve(sc34, "R4D-02 in-flight copy")
	t.Logf("R4D-02 bound: v3.4 posted at 206 over an unrevealed v3.3 triple; reveal at 221, copier at 222 gets %d = computing auditor %d; guard refuses the posted triple", crL, crH)
}

// R4D-04: a late v3.3 RevealSponsor (after t + revealw) reverts; its argument (the raw digest) is public in the tx
// but no storage key is written: no a0_sa, a0_st 0. The round's a0_task / from / upto exist, so the guard (every
// posted triple) still refuses it; a storage scan of reveals would not.
func TestR34DAuditR1V33LateRevealNoStorage(t *testing.T) {
	w, sc33, _ := r4dSetup(t, "owner", "H", "other")
	digest := apAns("task1-150-199")
	w.at(apStart)
	a33 := w.apPost(sc33, apFund, digest, "pepper")
	w.at(205)
	w.r3pEnter(sc33, a33, "H", digest)
	w.at(241) // sponsor window was 221..240
	w.mustFail(sc33, "RevealSponsor", "owner", 0, nil, "late RevealSponsor", gtU("a", a33), gtS("answer", digest), gtS("salt", "pepper"))
	if w.read(sc33, w.apKey(a33, "sa")) != nil || w.read(sc33, w.apEKey(a33, 0, "ans")) != nil {
		t.Fatalf("a reverted late reveal wrote storage")
	}
	r4dCheckDump(t, w, sc33, "late_reveal", "na", "a0_task", "a0_from", "a0_upto", "a0_sa", "a0_0_ans", "a0_st")
	t.Logf("R4D-04: late RevealSponsor reverted, no a0_sa / a0_0_ans; a0_task present, the guard refuses the posted triple")
}
