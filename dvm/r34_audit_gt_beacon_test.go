package dvm

// R34 independent audit of gametheory/contracts/gt_beacon.bas (deployed code is byte-identical to the file, checked
// against DERO.GetSC at the tip). D-21 non-consensus: tests only, no DVM semantics or gas change.
// Helpers: r32_gametheory_test.go (gtWorld), r33_audit_test.go (callAnon, callFee), r33_verify_common_test.go.

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

var r34BcToken = crypto.Hash{0x7b, 0x01, 0x02, 0x03} // any non-zero asset id (simulator credits without a debit)

// B1 (low, CONFIRMED): every entrypoint checks only DEROVALUE(); a non-DERO asset sent with a successful call is
// credited to the SC (dvm/sc.go:209-215) and the contract has no SEND_ASSET, so it stays there for good. The header
// claim "nothing can be stuck" holds for DERO only.
func TestR34AuditBeaconAssetStuck(t *testing.T) {
	w := gtNew(t, "owner", "alice")
	w.at(1000)
	sc := w.install("gt_beacon.bas", "owner")
	tok := map[crypto.Hash]uint64{r34BcToken: 77}
	w.must(sc, "Subscribe", "alice", 0, tok)
	w.must(sc, "Unsubscribe", "alice", 0, tok)
	w.must(sc, "Publish", "owner", 0, tok, gtS("k", "x"), gtS("v", "y"), gtU("from", 1), gtU("upto", 2))
	if got := w.held(sc, r34BcToken); got != 3*77 {
		t.Fatalf("asset held %d, want 231", got)
	}
	if w.held(sc, crypto.ZEROHASH) != 0 {
		t.Fatalf("DERO held")
	}
	if strings.Contains(gtCode(t, "gt_beacon.bas"), "SEND_ASSET") {
		t.Fatalf("contract can send assets; finding does not apply")
	}
	// install with an asset deposit also succeeds (Initialize checks DEROVALUE only)
	w2 := gtNew(t, "owner")
	sc2, _, _, err := w2.s.SCInstall(gtCode(t, "gt_beacon.bas"), map[crypto.Hash]uint64{r34BcToken: 5}, rpc.Arguments{}, w2.addr["owner"], 0)
	if err != nil {
		t.Fatalf("install with asset: %v", err)
	}
	if got := w2.held(sc2, r34BcToken); got != 5 {
		t.Fatalf("install asset held %d", got)
	}
	t.Logf("CONFIRMED: %d units of a non-DERO asset are held by the beacon with no path out", w.held(sc, r34BcToken))
}

// GT-A12 re-check: an anonymous (ring > 2, zero signer) install is refused, so no anonymous owner can exist.
func TestR34AuditBeaconAnonInstall(t *testing.T) {
	w := gtNew(t, "owner")
	if _, _, _, err := w.s.SCInstall(gtCode(t, "gt_beacon.bas"), map[crypto.Hash]uint64{}, rpc.Arguments{}, nil, 0); err == nil {
		t.Fatalf("anonymous install accepted (GT-A12 regressed)")
	}
}

// GT-A01 / access re-check: Initialize cannot run again (owner or anyone, ring-2 or anonymous); anonymous Publish,
// Subscribe and Unsubscribe are refused; the owner key is never rewritten.
func TestR34AuditBeaconAccess(t *testing.T) {
	w := gtNew(t, "owner", "eve")
	w.at(500)
	sc := w.install("gt_beacon.bas", "owner")
	w.mustFail(sc, "Initialize", "owner", 0, nil, "once")
	w.mustFail(sc, "Initialize", "eve", 0, nil, "once")
	if err := w.callAnon(sc, "Initialize", 0); err == nil {
		t.Fatalf("anonymous Initialize accepted")
	}
	if err := w.callAnon(sc, "Publish", 0, gtS("k", "x"), gtS("v", "y"), gtU("from", 1), gtU("upto", 2)); err == nil {
		t.Fatalf("anonymous Publish accepted")
	}
	if err := w.callAnon(sc, "Subscribe", 0); err == nil {
		t.Fatalf("anonymous Subscribe accepted")
	}
	if err := w.callAnon(sc, "Unsubscribe", 0); err == nil {
		t.Fatalf("anonymous Unsubscribe accepted")
	}
	// a key named like a control variable lands under the v_/r_/h_ prefixes only
	for _, k := range []string{"owner", "nent", "nsub", "C", "sub_" + hex.EncodeToString(w.addr["eve"].Compressed())[:28]} {
		w.must(sc, "Publish", "owner", 0, nil, gtS("k", k), gtS("v", "spoof"), gtU("from", 1), gtU("upto", 2))
	}
	// raw-binary key (32 bytes) as a Hash-typed argument is accepted as a String parameter (dvm/sc.go:229-231)
	var hk crypto.Hash
	hk[0] = 0xff
	w.must(sc, "Publish", "owner", 0, nil, rpc.Argument{Name: "k", DataType: rpc.DataHash, Value: hk}, gtS("v", "bin"), gtU("from", 1), gtU("upto", 2))
	if w.read(sc, "owner") != w.raw("owner") || w.readU(sc, "nent") != 6 || w.readU(sc, "nsub") != 0 {
		t.Fatalf("control keys moved: nent %v nsub %v", w.read(sc, "nent"), w.read(sc, "nsub"))
	}
	if w.vExists(sc, "sub_"+hex.EncodeToString(w.addr["eve"].Compressed())) {
		t.Fatalf("a published key created a subscriber entry")
	}
	if w.read(sc, "v_C") != "spoof" {
		t.Fatalf("v_C missing")
	}
}

// B2 (info, CONFIRMED by design): a published figure can be overwritten in place, including moving its measured
// range backwards; only h_ (publish height) changes and nent stays. State keeps no history (chain history does).
func TestR34AuditBeaconOverwrite(t *testing.T) {
	w := gtNew(t, "owner")
	w.at(1000)
	sc := w.install("gt_beacon.bas", "owner")
	w.must(sc, "Publish", "owner", 0, nil, gtS("k", "e1"), gtS("v", "pool 76000"), gtU("from", 900), gtU("upto", 950))
	w.at(1100)
	w.must(sc, "Publish", "owner", 0, nil, gtS("k", "e1"), gtS("v", "pool 999999"), gtU("from", 10), gtU("upto", 20))
	if w.read(sc, "v_e1") != "pool 999999" || w.read(sc, "r_e1") != "10-20" || w.readU(sc, "h_e1") != 1100 || w.readU(sc, "nent") != 1 {
		t.Fatalf("overwrite: v %v r %v h %v", w.read(sc, "v_e1"), w.read(sc, "r_e1"), w.read(sc, "h_e1"))
	}
	// an empty value is accepted (STRLEN(v) has no lower bound): the entry stays counted in nent
	w.must(sc, "Publish", "owner", 0, nil, gtS("k", "e1"), gtS("v", ""), gtU("from", 10), gtU("upto", 20))
	if w.read(sc, "v_e1") != "" || w.readU(sc, "nent") != 1 {
		t.Fatalf("empty value")
	}
}

// Counter integrity: nsub cannot underflow (double Unsubscribe refused), re-subscribe after unsubscribe works,
// the stored subscribe height is the inclusion height.
func TestR34AuditBeaconCounters(t *testing.T) {
	w := gtNew(t, "owner", "a", "b")
	w.at(10)
	sc := w.install("gt_beacon.bas", "owner")
	w.must(sc, "Subscribe", "a", 0, nil)
	w.must(sc, "Unsubscribe", "a", 0, nil)
	w.mustFail(sc, "Unsubscribe", "a", 0, nil, "twice")
	w.mustFail(sc, "Unsubscribe", "b", 0, nil, "never subscribed")
	w.at(20)
	w.must(sc, "Subscribe", "a", 0, nil)
	w.must(sc, "Subscribe", "b", 0, nil)
	if w.readU(sc, "nsub") != 2 || w.readU(sc, "sub_"+hex.EncodeToString(w.addr["a"].Compressed())) != 20 {
		t.Fatalf("nsub %v", w.read(sc, "nsub"))
	}
}

// Gas with mainnet storage limit = min(fee, 20000): the maximal Publish (32-byte key, 512-byte value, new key) fits
// at fee 20000 and the measured storage is reported; an under-feed call reverts with no state change (the fee is
// the caller's to set: GetGasEstimate).
func TestR34AuditBeaconGasFee(t *testing.T) {
	w := gtNew(t, "owner")
	w.at(1000)
	sc := w.install("gt_beacon.bas", "owner")
	k := strings.Repeat("k", 32)
	gc, gs, err := w.callFee(sc, "Publish", "owner", 0, 20000, gtS("k", k), gtS("v", strings.Repeat("v", 512)), gtU("from", 1), gtU("upto", 2))
	if err != nil {
		t.Fatalf("max Publish at fee 20000: %v", err)
	}
	t.Logf("max Publish: compute %d storage %d", gc, gs)
	if gc >= vComputeLimit || gs > vStorageLimit {
		t.Fatalf("over limits")
	}
	k2 := strings.Repeat("j", 32)
	if _, _, err := w.callFee(sc, "Publish", "owner", 0, gs/2, gtS("k", k2), gtS("v", strings.Repeat("v", 512)), gtU("from", 1), gtU("upto", 2)); err == nil {
		t.Fatalf("under-fee Publish accepted")
	}
	if w.vExists(sc, "v_"+k2) || w.readU(sc, "nent") != 1 {
		t.Fatalf("under-fee Publish left state")
	}
	gc, gs, err = w.callFee(sc, "Subscribe", "owner", 0, 20000)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	t.Logf("Subscribe: compute %d storage %d", gc, gs)
}
