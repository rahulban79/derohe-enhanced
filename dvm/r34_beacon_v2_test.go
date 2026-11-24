package dvm

// R34 W34-2: gt_beacon v2 (gametheory/contracts/gt_beacon.bas). The phase-1 PoCs of the beacon audit
// (dvm/r34_audit_gt_beacon_test.go, run against the FROZEN R33 source where they stay CONFIRMED) flipped into
// regression tests of v2, and a randomized invariant run with an independent model. D-21 non-consensus: tests only.

import (
	"encoding/hex"
	"fmt"
	mrand "math/rand"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"golang.org/x/crypto/sha3"
)

func bc2Sub(w *gtWorld, name string) string {
	h := sha3.Sum256(w.addr[name].Compressed())
	return "sub_" + hex.EncodeToString(h[:])
}

// BC-01 fixed: an asset sent with any call is returned by the owner with SweepAsset; not by anyone else, never DERO.
func TestR34BeaconV2FixAssetSweep(t *testing.T) {
	w := gtNew(t, "owner", "alice")
	w.at(1000)
	sc := w.installV3("gt_beacon.bas", "owner")
	tok := map[crypto.Hash]uint64{r34BcToken: 77}
	w.must(sc, "Subscribe", "alice", 0, tok)
	w.must(sc, "Publish", "owner", 0, tok, gtS("k", "x"), gtS("v", "y"), gtU("from", 1), gtU("upto", 2))
	x := hex.EncodeToString(r34BcToken[:])
	w.mustFail(sc, "SweepAsset", "alice", 0, nil, "owner only", gtS("asset", x), gtU("amt", 154))
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "DERO", gtS("asset", strings.Repeat("00", 32)), gtU("amt", 1))
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "over", gtS("asset", x), gtU("amt", 155))
	w.mustFail(sc, "SweepAsset", "owner", 5, nil, "no DERO deposit", gtS("asset", x), gtU("amt", 154))
	w.must(sc, "SweepAsset", "owner", 0, nil, gtS("asset", x), gtU("amt", 154))
	if w.held(sc, r34BcToken) != 0 || w.held(sc, crypto.ZEROHASH) != 0 {
		t.Fatalf("BC-01 not fixed: asset %d DERO %d held", w.held(sc, r34BcToken), w.held(sc, crypto.ZEROHASH))
	}
	w.tokenIs(r34BcToken, "owner", 154)
}

// BC-03 fixed: an overwrite keeps the previous version (o<n>_k), a range may not end before the previous one, an
// empty value is refused; the latest version stays under v_/r_/h_.
func TestR34BeaconV2FixHistory(t *testing.T) {
	w := gtNew(t, "owner")
	w.at(1000)
	sc := w.installV3("gt_beacon.bas", "owner")
	w.must(sc, "Publish", "owner", 0, nil, gtS("k", "e1"), gtS("v", "pool 76000"), gtU("from", 900), gtU("upto", 950))
	w.at(1100)
	w.mustFail(sc, "Publish", "owner", 0, nil, "range moved backwards", gtS("k", "e1"), gtS("v", "pool 999999"), gtU("from", 10), gtU("upto", 20))
	w.mustFail(sc, "Publish", "owner", 0, nil, "empty value", gtS("k", "e1"), gtS("v", ""), gtU("from", 900), gtU("upto", 990))
	w.must(sc, "Publish", "owner", 0, nil, gtS("k", "e1"), gtS("v", "pool 77000"), gtU("from", 900), gtU("upto", 990))
	w.at(1200)
	w.must(sc, "Publish", "owner", 0, nil, gtS("k", "e1"), gtS("v", "pool 78000"), gtU("from", 950), gtU("upto", 990))
	if w.read(sc, "v_e1") != "pool 78000" || w.read(sc, "r_e1") != "950-990" || w.readU(sc, "h_e1") != 1200 || w.readU(sc, "nent") != 1 || w.readU(sc, "n_e1") != 2 {
		t.Fatalf("latest: v %v r %v h %v n %v", w.read(sc, "v_e1"), w.read(sc, "r_e1"), w.read(sc, "h_e1"), w.read(sc, "n_e1"))
	}
	if w.read(sc, "o1_e1") != "pool 76000 | 900-950 | 1000" || w.read(sc, "o2_e1") != "pool 77000 | 900-990 | 1100" {
		t.Fatalf("BC-03 not fixed: history %v / %v", w.read(sc, "o1_e1"), w.read(sc, "o2_e1"))
	}
}

// BC-04 fixed: Subscribe stores the SHA3 of the key, never the key; Unsubscribe removes it; anonymous refused.
func TestR34BeaconV2FixSubscribePseudonym(t *testing.T) {
	w := gtNew(t, "owner", "a")
	w.at(10)
	sc := w.installV3("gt_beacon.bas", "owner")
	w.must(sc, "Subscribe", "a", 0, nil)
	if w.vExists(sc, "sub_"+hex.EncodeToString(w.addr["a"].Compressed())) || w.readU(sc, bc2Sub(w, "a")) != 10 {
		t.Fatalf("BC-04 not fixed: the raw key is stored")
	}
	w.mustFail(sc, "Subscribe", "a", 0, nil, "once")
	if err := w.callAnon(sc, "Subscribe", 0); err == nil {
		t.Fatalf("anonymous Subscribe")
	}
	w.must(sc, "Unsubscribe", "a", 0, nil)
	if w.vExists(sc, bc2Sub(w, "a")) || w.readU(sc, "nsub") != 0 {
		t.Fatalf("unsubscribe")
	}
}

// BC-05 fixed: ownership moves in two steps (Transfer by the owner, Accept by the named key); headers can be updated
// by the owner within bounds; a non-address, a third party and a stale owner are refused.
func TestR34BeaconV2FixOwnership(t *testing.T) {
	w := gtNew(t, "owner", "next", "eve")
	w.at(10)
	sc := w.installV3("gt_beacon.bas", "owner")
	w.mustFail(sc, "Transfer", "eve", 0, nil, "owner only", gtS("a", w.addr["eve"].String()))
	w.mustFail(sc, "Transfer", "owner", 0, nil, "not an address", gtS("a", "dero1nothing"))
	w.mustFail(sc, "Accept", "next", 0, nil, "nothing pending")
	w.must(sc, "Transfer", "owner", 0, nil, gtS("a", w.addr["next"].String()))
	w.mustFail(sc, "Accept", "eve", 0, nil, "not the named key")
	w.must(sc, "Accept", "next", 0, nil)
	if w.read(sc, "owner") != w.raw("next") || w.vExists(sc, "pend") {
		t.Fatalf("BC-05 not fixed: owner %x", w.read(sc, "owner"))
	}
	w.mustFail(sc, "Publish", "owner", 0, nil, "old owner", gtS("k", "x"), gtS("v", "y"), gtU("from", 1), gtU("upto", 2))
	w.must(sc, "Publish", "next", 0, nil, gtS("k", "x"), gtS("v", "y"), gtU("from", 1), gtU("upto", 2))
	w.mustFail(sc, "SetHdr", "owner", 0, nil, "old owner", gtS("d", "d"), gtS("i", ""))
	w.mustFail(sc, "SetHdr", "next", 0, nil, "empty description", gtS("d", ""), gtS("i", ""))
	w.mustFail(sc, "SetHdr", "next", 0, nil, "too long", gtS("d", strings.Repeat("d", 257)), gtS("i", ""))
	w.must(sc, "SetHdr", "next", 0, nil, gtS("d", "measured figures only"), gtS("i", "https://example.invalid/i.png"))
	if w.read(sc, "descrHdr") != "measured figures only" || w.read(sc, "nameHdr") != "DERO game-theory suite beacon" {
		t.Fatalf("headers")
	}
	if err := w.callAnon(sc, "Accept", 0); err == nil {
		t.Fatalf("anonymous Accept")
	}
}

// v2 invariants over random calls: the beacon holds no DERO; nent = distinct keys; nsub = subscribers; every key's
// latest value and range match the model, and every overwrite left the exact previous version in its history.
func TestR34BeaconV2Random(t *testing.T) {
	names := []string{"owner", "s1", "s2", "s3", "x"}
	w := gtNew(t, names...)
	w.at(100)
	sc := w.installV3("gt_beacon.bas", "owner")
	l := vNewLedger(t, w, sc)
	type ver struct {
		v       string
		from, u uint64
		h       uint64
	}
	keys := map[string][]ver{}
	subs := map[string]bool{}
	owner := "owner"
	H := uint64(100)
	rng := mrand.New(mrand.NewSource(34))
	pick := func(s ...string) string { return s[rng.Intn(len(s))] }
	check := func() {
		l.conserve(0, "the beacon holds nothing")
		if got := w.readU(sc, "nent"); got != uint64(len(keys)) {
			t.Fatalf("nent %d, keys %d", got, len(keys))
		}
		if got := w.readU(sc, "nsub"); got != uint64(len(subs)) {
			t.Fatalf("nsub %d, subs %d", got, len(subs))
		}
		for _, n := range names {
			if w.vExists(sc, bc2Sub(w, n)) != subs[n] {
				t.Fatalf("subscriber %s", n)
			}
		}
		for k, vs := range keys {
			last := vs[len(vs)-1]
			if w.read(sc, "v_"+k) != last.v || w.read(sc, "r_"+k) != fmt.Sprintf("%d-%d", last.from, last.u) || w.readU(sc, "n_"+k) != uint64(len(vs)-1) {
				t.Fatalf("key %s latest", k)
			}
			for i := 0; i < len(vs)-1; i++ {
				want := fmt.Sprintf("%s | %d-%d | %d", vs[i].v, vs[i].from, vs[i].u, vs[i].h)
				if got := w.read(sc, fmt.Sprintf("o%d_%s", i+1, k)); got != want {
					t.Fatalf("history o%d_%s = %v, want %s", i+1, k, got, want)
				}
			}
		}
		if w.read(sc, "owner") != w.raw(owner) {
			t.Fatalf("owner")
		}
	}
	pend := ""
	for step := 0; step < 800; step++ {
		H += uint64(rng.Intn(3))
		w.at(H)
		dep := uint64(0)
		if rng.Intn(12) == 0 {
			dep = uint64(1 + rng.Intn(100))
		}
		switch a := rng.Intn(20); {
		case a < 10:
			who := pick(owner, owner, "x")
			k := fmt.Sprintf("k%d", rng.Intn(8))
			if rng.Intn(20) == 0 {
				k = strings.Repeat("q", 30+rng.Intn(5))
			}
			v := strings.Repeat("v", rng.Intn(520))
			from := uint64(rng.Intn(int(H) + 5))
			upto := from + uint64(rng.Intn(20))
			vs := keys[k]
			ok := who == owner && dep == 0 && len(k) > 0 && len(k) <= 32 && len(v) > 0 && len(v) <= 512 && from <= upto && upto <= H &&
				(len(vs) == 0 || upto >= vs[len(vs)-1].u)
			l.do(ok, "Publish", who, dep, nil, nil, gtS("k", k), gtS("v", v), gtU("from", from), gtU("upto", upto))
			if ok {
				keys[k] = append(vs, ver{v, from, upto, H})
			}
		case a < 14:
			who := pick("s1", "s2", "s3", "x", "owner")
			ok := dep == 0 && !subs[who]
			l.do(ok, "Subscribe", who, dep, nil, nil)
			if ok {
				subs[who] = true
			}
		case a < 17:
			who := pick("s1", "s2", "s3", "x", "owner")
			ok := dep == 0 && subs[who]
			l.do(ok, "Unsubscribe", who, dep, nil, nil)
			if ok {
				delete(subs, who)
			}
		case a < 18:
			who, to := pick(owner, "x"), pick(names...)
			ok := dep == 0 && who == owner
			l.do(ok, "Transfer", who, dep, nil, nil, gtS("a", w.addr[to].String()))
			if ok {
				pend = to
			}
		default:
			who := pick(names...)
			ok := dep == 0 && pend != "" && who == pend
			l.do(ok, "Accept", who, dep, nil, nil)
			if ok {
				owner, pend = who, ""
			}
		}
		check()
	}
	hist := 0
	for _, vs := range keys {
		hist += len(vs) - 1
	}
	t.Logf("%d calls, %d keys, %d earlier versions kept, %d subscribers, owner %s", l.calls, len(keys), hist, len(subs), owner)
	if hist == 0 {
		t.Fatalf("no overwrite exercised")
	}
	vGas(t, w, "gt_beacon.bas")
}
