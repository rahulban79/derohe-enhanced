package dvm

// R34 GT-B47: gt_beacon v3 (gametheory/contracts/r34/gt_beacon_v3.bas, a NEW contract; the live v2 source
// gametheory/contracts/gt_beacon.bas is unchanged). Each v2 re-audit finding of GT-B47 as a proof of concept against
// v2 and a regression test on v3; a randomized invariant run with an independent model. D-21 non-consensus: tests only.
//
//   RA-BC-I1 (info) the history value o<n>_<k> puts the value first, so a value with " | " misparses   TestR34BeaconV3RABCI1History
//   RA-BC-I2 (info) SweepAsset pays the owner                                                         TestR34BeaconV3RABCI2Sweep
//   RA-BC-I3 (info) no explicit cancel of a pending Transfer                                          TestR34BeaconV3RABCI3Cancel
//   RA-BC-L1 (low)  an identical re-Publish adds one identical history entry per call                 TestR34BeaconV3RABCL1Duplicate

import (
	"encoding/hex"
	"fmt"
	mrand "math/rand"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

const bc3File = "r34/gt_beacon_v3.bas"

// bc3Split is the v3 reader: "<from>-<upto> | <h> | <v>" split at the first two separators (range and height never
// hold a bar)
func bc3Split(s string) (string, string, string) {
	p := strings.SplitN(s, " | ", 3)
	if len(p) != 3 {
		return "", "", ""
	}
	return p[0], p[1], p[2]
}

func bc3World(t *testing.T, file string, names ...string) (*gtWorld, crypto.Hash) {
	w := gtNew(t, append([]string{"owner"}, names...)...)
	w.at(1000)
	return w, w.installV3(file, "owner")
}

// RA-BC-I1: CONFIRMED on v2 — a value holding " | " (the playbooks' own audit-round entries do, gt_cycle.beacon_entry)
// makes a left-to-right split of o<n>_<k> read a part of the value as the range. FIXED on v3: the history entry is
// "<from>-<upto> | <h> | <v>", so splitting at the first two separators returns the value byte for byte.
func TestR34BeaconV3RABCI1History(t *testing.T) {
	val := "task 1 tip | range 7928701-7928800 | bounty 1000"
	w2, s2 := bc3World(t, "gt_beacon.bas")
	w2.must(s2, "Publish", "owner", 0, nil, gtS("k", "audit_r1"), gtS("v", val), gtU("from", 900), gtU("upto", 950))
	w2.must(s2, "Publish", "owner", 0, nil, gtS("k", "audit_r1"), gtS("v", "next"), gtU("from", 900), gtU("upto", 990))
	o2 := w2.read(s2, "o1_audit_r1").(string)
	if parts := strings.Split(o2, " | "); len(parts) != 5 || parts[1] == "900-950" {
		t.Fatalf("RA-BC-I1 PoC: v2 history %q splits cleanly", o2)
	}
	t.Logf("RA-BC-I1 CONFIRMED on v2: %q splits into %d fields; field 2 reads %q, not the range 900-950", o2, len(strings.Split(o2, " | ")), strings.Split(o2, " | ")[1])
	w, sc := bc3World(t, bc3File)
	rng := mrand.New(mrand.NewSource(47))
	prev := []string{}
	H := uint64(1000)
	for i := 0; i < 40; i++ {
		v := ""
		for j := 0; j < 1+rng.Intn(6); j++ {
			v += []string{" | ", "|", "a", " ", "1-2", "|| "}[rng.Intn(6)]
		}
		if strings.TrimSpace(v) == "" || len(v) > 512 {
			v = "x | y"
		}
		H += 3
		w.at(H)
		from, upto := uint64(900), 900+uint64(i)
		w.must(sc, "Publish", "owner", 0, nil, gtS("k", "e"), gtS("v", v), gtU("from", from), gtU("upto", upto))
		prev = append(prev, fmt.Sprintf("%d-%d|%d|%s", from, upto, H, v))
	}
	for i := 1; i < len(prev); i++ {
		r, h, v := bc3Split(w.read(sc, fmt.Sprintf("o%d_e", i)).(string))
		if r+"|"+h+"|"+v != prev[i-1] {
			t.Fatalf("RA-BC-I1 not fixed: o%d_e reads (%q, %q, %q), want %q", i, r, h, v, prev[i-1])
		}
	}
	t.Logf("RA-BC-I1 FIXED on v3: %d history entries with bar-laden values each split back exactly", len(prev)-1)
}

// RA-BC-I2: CONFIRMED on v2 — a mistaken asset is swept to the owner. FIXED on v3 as for gt_pool v4 (RA1-05):
// SweepAsset(asset, amt, to) pays the named address; DERO and an invalid address are refused; stated limit: the
// owner names the recipient.
func TestR34BeaconV3RABCI2Sweep(t *testing.T) {
	x := hex.EncodeToString(r34BcToken[:])
	w2, s2 := bc3World(t, "gt_beacon.bas", "eve")
	w2.must(s2, "Subscribe", "eve", 0, map[crypto.Hash]uint64{r34BcToken: 40})
	w2.must(s2, "SweepAsset", "owner", 0, nil, gtS("asset", x), gtU("amt", 40))
	w2.tokenIs(r34BcToken, "owner", 40)
	t.Logf("RA-BC-I2 CONFIRMED on v2: eve's 40 went to the owner")
	w, sc := bc3World(t, bc3File, "eve")
	w.must(sc, "Subscribe", "eve", 0, map[crypto.Hash]uint64{r34BcToken: 40})
	to := gtS("to", w.addr["eve"].String())
	w.mustFail(sc, "SweepAsset", "eve", 0, nil, "owner only", gtS("asset", x), gtU("amt", 40), to)
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "DERO", gtS("asset", strings.Repeat("00", 32)), gtU("amt", 1), to)
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "not an address", gtS("asset", x), gtU("amt", 40), gtS("to", "dero1nothing"))
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "over", gtS("asset", x), gtU("amt", 41), to)
	w.must(sc, "SweepAsset", "owner", 0, nil, gtS("asset", x), gtU("amt", 40), to)
	w.tokenIs(r34BcToken, "eve", 40)
	w.tokenIs(r34BcToken, "owner", 0)
	if w.held(sc, r34BcToken) != 0 || w.held(sc, crypto.ZEROHASH) != 0 {
		t.Fatalf("v3 holds something")
	}
	t.Logf("RA-BC-I2 FIXED on v3: returned to the named sender")
}

// RA-BC-I3: CONFIRMED on v2 — no Cancel entrypoint (the call reverts); the only way back is Transfer(self) + Accept.
// FIXED on v3: Cancel() by the owner deletes the pending name, after which the named key cannot Accept.
func TestR34BeaconV3RABCI3Cancel(t *testing.T) {
	w2, s2 := bc3World(t, "gt_beacon.bas", "next")
	w2.must(s2, "Transfer", "owner", 0, nil, gtS("a", w2.addr["next"].String()))
	w2.mustFail(s2, "Cancel", "owner", 0, nil, "v2 has no Cancel")
	t.Logf("RA-BC-I3 CONFIRMED on v2: no Cancel; a named key keeps its Accept until the owner names another")
	w, sc := bc3World(t, bc3File, "next", "eve")
	w.mustFail(sc, "Cancel", "owner", 0, nil, "nothing pending")
	w.must(sc, "Transfer", "owner", 0, nil, gtS("a", w.addr["next"].String()))
	w.mustFail(sc, "Cancel", "eve", 0, nil, "owner only")
	w.mustFail(sc, "Cancel", "next", 0, nil, "the named key cannot cancel")
	w.mustFail(sc, "Cancel", "owner", 1, nil, "no deposit")
	if err := w.callAnon(sc, "Cancel", 0); err == nil {
		t.Fatalf("anonymous Cancel")
	}
	w.must(sc, "Cancel", "owner", 0, nil)
	if w.vExists(sc, "pend") {
		t.Fatalf("pend kept")
	}
	w.mustFail(sc, "Accept", "next", 0, nil, "cancelled")
	if w.read(sc, "owner") != w.raw("owner") {
		t.Fatalf("owner changed")
	}
	w.must(sc, "Transfer", "owner", 0, nil, gtS("a", w.addr["next"].String()))
	w.must(sc, "Accept", "next", 0, nil)
	t.Logf("RA-BC-I3 FIXED on v3: Cancel deletes the pending name; a new Transfer + Accept still works")
}

// RA-BC-L1: CONFIRMED on v2 — publishing the same value with the same range again (playbooks/gt_pool_cycle.py
// republished pool_scid every epoch) adds one identical history entry per call. FIXED on v3: an identical
// re-Publish is refused; a new value or a new range is accepted. (The cycle also skips an identical publish:
// gt_pool_cycle.publish_needed, KAT; and records the install height from the tx's inclusion height.)
func TestR34BeaconV3RABCL1Duplicate(t *testing.T) {
	args := []rpc.Argument{gtS("k", "pool_scid"), gtS("v", "3f2a"), gtU("from", 900), gtU("upto", 900)}
	w2, s2 := bc3World(t, "gt_beacon.bas")
	for i := 0; i < 3; i++ {
		w2.must(s2, "Publish", "owner", 0, nil, args...)
	}
	if w2.readU(s2, "n_pool_scid") != 2 || w2.read(s2, "o1_pool_scid") != w2.read(s2, "o2_pool_scid") {
		t.Fatalf("RA-BC-L1 PoC: v2 history %v", w2.read(s2, "n_pool_scid"))
	}
	t.Logf("RA-BC-L1 CONFIRMED on v2: 3 identical Publish calls keep 2 identical history entries")
	w, sc := bc3World(t, bc3File)
	w.must(sc, "Publish", "owner", 0, nil, args...)
	w.mustFail(sc, "Publish", "owner", 0, nil, "identical", args...)
	w.must(sc, "Publish", "owner", 0, nil, gtS("k", "pool_scid"), gtS("v", "3f2a"), gtU("from", 900), gtU("upto", 950))
	w.must(sc, "Publish", "owner", 0, nil, gtS("k", "pool_scid"), gtS("v", "3f2b"), gtU("from", 900), gtU("upto", 950))
	if w.readU(sc, "n_pool_scid") != 2 || w.readU(sc, "nent") != 1 {
		t.Fatalf("v3 history count %d", w.readU(sc, "n_pool_scid"))
	}
	t.Logf("RA-BC-L1 FIXED on v3: the identical call refused; a new range and a new value each kept one entry")
}

// v3 invariants over random calls: no DERO held; nent = distinct keys; nsub = subscribers; latest value and range;
// every earlier version kept exactly as "<range> | <h> | <v>"; no two consecutive versions identical; owner, pend
func TestR34BeaconV3Random(t *testing.T) {
	names := []string{"owner", "s1", "s2", "s3", "x"}
	w := gtNew(t, names...)
	w.at(100)
	sc := w.installV3(bc3File, "owner")
	l := vNewLedger(t, w, sc)
	type ver struct {
		v       string
		from, u uint64
		h       uint64
	}
	keys := map[string][]ver{}
	subs := map[string]bool{}
	owner, pend := "owner", ""
	H := uint64(100)
	rng := mrand.New(mrand.NewSource(3434))
	pick := func(s ...string) string { return s[rng.Intn(len(s))] }
	check := func() {
		l.conserve(0, "the beacon holds nothing")
		if w.readU(sc, "nent") != uint64(len(keys)) || w.readU(sc, "nsub") != uint64(len(subs)) || w.readU(sc, "ver") != 3 {
			t.Fatalf("counters")
		}
		for k, vs := range keys {
			last := vs[len(vs)-1]
			if w.read(sc, "v_"+k) != last.v || w.read(sc, "r_"+k) != fmt.Sprintf("%d-%d", last.from, last.u) || w.readU(sc, "n_"+k) != uint64(len(vs)-1) {
				t.Fatalf("key %s latest", k)
			}
			for i := 0; i < len(vs)-1; i++ {
				r, h, v := bc3Split(w.read(sc, fmt.Sprintf("o%d_%s", i+1, k)).(string))
				if r != fmt.Sprintf("%d-%d", vs[i].from, vs[i].u) || h != fmt.Sprint(vs[i].h) || v != vs[i].v {
					t.Fatalf("history o%d_%s", i+1, k)
				}
				if vs[i].v == vs[i+1].v && vs[i].from == vs[i+1].from && vs[i].u == vs[i+1].u {
					t.Fatalf("INVARIANT FAILS (no identical versions): %s %d", k, i)
				}
			}
		}
		if w.read(sc, "owner") != w.raw(owner) || (pend == "") == w.vExists(sc, "pend") {
			t.Fatalf("owner / pend")
		}
	}
	for step := 0; step < 900; step++ {
		H += uint64(rng.Intn(3))
		w.at(H)
		dep := uint64(0)
		if rng.Intn(12) == 0 {
			dep = uint64(1 + rng.Intn(100))
		}
		switch a := rng.Intn(22); {
		case a < 10:
			who := pick(owner, owner, "x")
			k := fmt.Sprintf("k%d", rng.Intn(6))
			v := []string{"a", "a | b", "c|d | e", strings.Repeat("v", 1+rng.Intn(520))}[rng.Intn(4)]
			from := uint64(rng.Intn(4))
			upto := from + uint64(rng.Intn(3))
			if upto > H {
				upto = H
			}
			vs := keys[k]
			ok := who == owner && dep == 0 && len(v) <= 512 && from <= upto && upto <= H && (len(vs) == 0 || upto >= vs[len(vs)-1].u)
			if ok && len(vs) > 0 {
				lv := vs[len(vs)-1]
				ok = !(lv.v == v && lv.from == from && lv.u == upto)
			}
			l.do(ok, "Publish", who, dep, nil, nil, gtS("k", k), gtS("v", v), gtU("from", from), gtU("upto", upto))
			if ok {
				keys[k] = append(vs, ver{v, from, upto, H})
			}
		case a < 13:
			who := pick("s1", "s2", "x", "owner")
			ok := dep == 0 && !subs[who]
			l.do(ok, "Subscribe", who, dep, nil, nil)
			if ok {
				subs[who] = true
			}
		case a < 15:
			who := pick("s1", "s2", "x", "owner")
			ok := dep == 0 && subs[who]
			l.do(ok, "Unsubscribe", who, dep, nil, nil)
			if ok {
				delete(subs, who)
			}
		case a < 17:
			who, to := pick(owner, "x"), pick(names...)
			ok := dep == 0 && who == owner
			l.do(ok, "Transfer", who, dep, nil, nil, gtS("a", w.addr[to].String()))
			if ok {
				pend = to
			}
		case a < 19:
			who := pick(owner, "x")
			ok := dep == 0 && who == owner && pend != ""
			l.do(ok, "Cancel", who, dep, nil, nil)
			if ok {
				pend = ""
			}
		case a < 20:
			who := pick(owner, "x")
			ok := dep == 0 && who == owner
			l.do(ok, "SetHdr", who, dep, nil, nil, gtS("d", "measured"), gtS("i", ""))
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
	vGas(t, w, bc3File)
}

// GT-B78 practice for v3: every entrypoint is called by a v3 test, described in the sidecar, and refuses a deposit
func TestR34BeaconV3EveryEntrypointTested(t *testing.T) {
	src := gtCodeV3(t, bc3File)
	self, _ := os.ReadFile("r34_beacon_v3_test.go")
	md, err := os.ReadFile("../gametheory/contracts/gt_beacon.md")
	if err != nil {
		t.Fatal(err)
	}
	rx := regexp.MustCompile(`(?s)Function ([A-Z]\w*)\(.*?End Function`)
	n := 0
	for _, m := range rx.FindAllStringSubmatch(src, -1) {
		n++
		if !strings.Contains(m[0], "IF DEROVALUE() != 0 THEN GOTO 900") {
			t.Errorf("%s does not refuse a deposit", m[1])
		}
		if !strings.Contains(string(md), m[1]) {
			t.Errorf("%s not described in gt_beacon.md", m[1])
		}
		if m[1] != "Initialize" && !strings.Contains(string(self), `"`+m[1]+`"`) {
			t.Errorf("%s not called by a v3 test", m[1])
		}
		if strings.Contains(m[0], "SEND_DERO_TO_ADDRESS") {
			t.Errorf("%s sends DERO", m[1])
		}
	}
	for i := 1; i <= 6; i++ {
		if !strings.Contains(string(md), fmt.Sprintf("| B%d |", i)) {
			t.Errorf("invariant B%d not stated in gt_beacon.md", i)
		}
	}
	t.Logf("%d v3 entrypoints: each refuses a deposit, is described and is called", n)
}
