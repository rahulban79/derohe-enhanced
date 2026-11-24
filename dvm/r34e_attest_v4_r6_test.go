package dvm

// R34 closure round 3 (r34e): regressions of the audit round 6 findings on gametheory/contracts/r34/gt_attest_v4.bas
// and its sidecar gt_attest_v4.md. All three are info findings on stated figures; each test MEASURES the figure on
// the simulator, requires the sidecar to state the measured value, and requires the old (round-5) sidecar sentence to
// FAIL the same check, so the test fails on the a5a6fcda sidecar and passes now.
//
//   AUD-ATT4-R6-01  TestR34EAttestV4R6InstallGasStated   install storage gas stated 14,981 / 5,019, measured 14,982 / 5,018
//   AUD-ATT4-R6-02  TestR34EAttestV4R6ChallengeLockStated challenger deposit lock stated "at most 400", measured >= 401
//   AUD-ATT4-R6-03  TestR34EAttestV4R6ClaimBondStated     maxcb called "the largest claim bond"; ReClaim grows b to (maxrc+1)*cb

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func at4R6Sidecar(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../gametheory/contracts/r34/gt_attest_v4.md")
	if err != nil {
		t.Fatalf("sidecar: %v", err)
	}
	return string(b)
}

func at4R6Num(s string) uint64 {
	v, err := strconv.ParseUint(strings.ReplaceAll(s, ",", ""), 10, 64)
	if err != nil {
		return 1<<64 - 1
	}
	return v
}

var at4R6GasRe = regexp.MustCompile(`v4 needs ([0-9,]+)\s+\(([0-9.]+) %, ([0-9,]+) headroom`)

// at4R6GasCheck: the sidecar's "v4 needs G (P %, H headroom" names the measured g4 and 20,000 - g4.
func at4R6GasCheck(side string, g4 uint64) []string {
	m := at4R6GasRe.FindAllStringSubmatch(side, -1)
	if len(m) != 1 {
		return []string{fmt.Sprintf("%d 'v4 needs' statements, want 1", len(m))}
	}
	var bad []string
	if at4R6Num(m[0][1]) != g4 {
		bad = append(bad, fmt.Sprintf("stated %s storage gas, measured %d", m[0][1], g4))
	}
	if at4R6Num(m[0][3]) != 20000-g4 {
		bad = append(bad, fmt.Sprintf("stated %s headroom, measured %d", m[0][3], 20000-g4))
	}
	if want := fmt.Sprintf("%.1f", float64(g4)*100/20000); m[0][2] != want {
		bad = append(bad, fmt.Sprintf("stated %s %%, measured %s %%", m[0][2], want))
	}
	return bad
}

// AUD-ATT4-R6-01.
func TestR34EAttestV4R6InstallGasStated(t *testing.T) {
	w := gtNew(t, "owner")
	_, _, g4, err := gtInstallCapped(w.s, at4Code(t), w.addr["owner"])
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	side := at4R6Sidecar(t)
	if bad := at4R6GasCheck(side, g4); len(bad) != 0 {
		t.Fatalf("GASSTATED: %v", bad)
	}
	old := "v4 needs 14,981\n(74.9 %, 5,019 headroom;"
	if g4 != 14981 {
		if bad := at4R6GasCheck(at4R6GasRe.ReplaceAllString(side, old), g4); len(bad) == 0 {
			t.Fatalf("GASSTATED: the round-5 sidecar figure (14,981 / 5,019) passed the check at measured %d", g4)
		}
	}
	t.Logf("AUD-ATT4-R6-01 fixed: v4 install storage gas measured %d (%.1f %%, headroom %d), as stated in the sidecar", g4, float64(g4)*100/20000, 20000-g4)
}

var at4R6LockRe = regexp.MustCompile("at least `window \\+ commitw \\+ revealw \\+ 1` blocks,\\s+([0-9,]+) with the defaults")

// AUD-ATT4-R6-02.
func TestR34EAttestV4R6ChallengeLockStated(t *testing.T) {
	w, scid := at4Ready(t)
	h := uint64(3000)
	w.at(h)
	bond := w.readU(scid, "bond")
	w.must(scid, "Claim", "miner", 3*bond, nil, gtU("from", 1000), gtU("upto", 1009), gtU("k", 3))
	w.must(scid, "Challenge", "chal", 3*bond, nil, gtU("i", 0)) // Challenge line 60 admits the claim height itself
	w.must(scid, "Claim", "miner", 3*bond, nil, gtU("from", 1010), gtU("upto", 1019), gtU("k", 3))
	win := w.readU(scid, "window")
	lim := win + w.readU(scid, "commitw") + w.readU(scid, "revealw")
	w.at(h + win + 1)
	if w.call(scid, "Challenge", "other", 3*bond, nil, gtU("i", 1)) == nil {
		t.Fatalf("LOCK: Challenge accepted at h + window + 1")
	}
	w.at(h + win)
	w.must(scid, "Challenge", "other", 3*bond, nil, gtU("i", 1)) // the last admitted height, d = window
	w.at(h + lim)
	if w.call(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", 0)) == nil {
		t.Fatalf("LOCK: ClaimChallenger accepted before Finalize")
	}
	if w.call(scid, "Finalize", "chal", 0, nil, gtU("i", 0)) == nil {
		t.Fatalf("LOCK: Finalize accepted at h + %d", lim)
	}
	w.at(h + lim + 1)
	w.must(scid, "Finalize", "chal", 0, nil, gtU("i", 0)) // permissionless: the watcher itself finalizes
	w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", 0))
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 1))
	w.must(scid, "ClaimChallenger", "other", 0, nil, gtU("i", 1))
	lock := lim + 1
	if late := (h + lim + 1) - (h + win); late != lock-win {
		t.Fatalf("LOCK: late challenge lock %d, want %d", late, lock-win)
	}
	if !strings.Contains(at4R6Sidecar(t), fmt.Sprintf("locked at least %d - d blocks, %d at the last\n  admitted height", lock, lock-win)) {
		t.Fatalf("LOCK: the sidecar does not state the late-challenge lock %d - d (%d at d = window)", lock, lock-win)
	}
	side := at4R6Sidecar(t)
	check := func(s string) []string {
		var bad []string
		m := at4R6LockRe.FindAllStringSubmatch(s, -1)
		if len(m) != 1 {
			bad = append(bad, fmt.Sprintf("%d lock statements, want 1", len(m)))
		} else if at4R6Num(m[0][1]) != lock {
			bad = append(bad, fmt.Sprintf("stated %s blocks, measured %d", m[0][1], lock))
		}
		if strings.Contains(s, "at most `window + commitw + revealw` blocks") {
			bad = append(bad, "the round-5 'at most window + commitw + revealw' statement is still present")
		}
		return bad
	}
	if bad := check(side); len(bad) != 0 {
		t.Fatalf("LOCK: %v", bad)
	}
	old := "at most `window + commitw + revealw` blocks, 400\n  with the defaults"
	if bad := check(at4R6LockRe.ReplaceAllString(side, old)); len(bad) == 0 {
		t.Fatalf("LOCK: the round-5 sidecar sentence passed the check")
	}
	t.Logf("AUD-ATT4-R6-02 fixed: challenge at h = %d, Finalize refused at h + %d, accepted at h + %d; deposit locked at least %d blocks, as stated", h, lim, lim+1, lock)
}

var at4R6BondRe = regexp.MustCompile("escalates to at most `\\(maxrc \\+ 1\\) \\* cb` on ReClaim,\\s+([0-9,]+) atomic at `cb` = maxcb and maxrc = ([0-9]+)")

// AUD-ATT4-R6-03.
func TestR34EAttestV4R6ClaimBondStated(t *testing.T) {
	w, scid := at4Ready(t)
	h := uint64(3000)
	w.at(h)
	bond := w.readU(scid, "bond")
	maxcb := w.readU(scid, "maxcb")
	maxrc := w.readU(scid, "maxrc")
	k := maxcb / bond
	cb := k * bond
	if cb != maxcb {
		t.Fatalf("setup: maxcb %d is not a multiple of bond %d", maxcb, bond)
	}
	w.must(scid, "Claim", "miner", cb, nil, gtU("from", 1000), gtU("upto", 1009), gtU("k", k))
	b, top := cb, cb
	var i uint64
	for g := uint64(0); g <= maxrc; g++ { // maxrc escalating ReClaims, then one more that resets b to cb
		w.must(scid, "Challenge", "chal", cb, nil, gtU("i", i)) // juror-less: undecided (status 4)
		w.at(h + at3Window + at3Commitw + at3Revealw + 1)
		w.must(scid, "Finalize", "other", 0, nil, gtU("i", i))
		w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", i))
		next := b + cb
		if g == maxrc {
			next = cb // ReClaim line 200
			if w.call(scid, "ReClaim", "miner", b+cb, nil, gtU("i", i)) == nil {
				t.Fatalf("BOND: ReClaim at g = maxrc took b + cb = %d", b+cb)
			}
		}
		w.must(scid, "ReClaim", "miner", next, nil, gtU("i", i))
		b = next
		i++
		h = w.s.height
		if got := w.readU(scid, fmt.Sprintf("c%db", i)); got != b {
			t.Fatalf("BOND: c%db = %d, want %d", i, got, b)
		}
		if got := w.readU(scid, fmt.Sprintf("c%dcb", i)); got != cb {
			t.Fatalf("BOND: c%dcb = %d, want cb %d", i, got, cb)
		}
		if b > top {
			top = b
		}
	}
	if top != (maxrc+1)*cb || b != cb {
		t.Fatalf("BOND: largest b %d, want (maxrc + 1) * cb = %d; after the reset b = %d, want %d", top, (maxrc+1)*cb, b, cb)
	}
	side := at4R6Sidecar(t)
	check := func(s string) []string {
		var bad []string
		if strings.Contains(s, "the largest claim bond") {
			bad = append(bad, "maxcb is still called 'the largest claim bond'")
		}
		m := at4R6BondRe.FindAllStringSubmatch(s, -1)
		if len(m) != 1 {
			bad = append(bad, fmt.Sprintf("%d claimant-bond bound statements, want 1", len(m)))
		} else if at4R6Num(m[0][1]) != top || at4R6Num(m[0][2]) != maxrc {
			bad = append(bad, fmt.Sprintf("stated %s atomic at maxrc %s, measured %d at maxrc %d", m[0][1], m[0][2], top, maxrc))
		}
		return bad
	}
	if bad := check(side); len(bad) != 0 {
		t.Fatalf("BOND: %v", bad)
	}
	old := strings.Replace(side, "`maxcb` (r5: the largest challenge bond `cb`, so the largest\nsingle challenge deposit", "`maxcb` (r5: the largest claim bond, so the largest\nchallenge deposit", 1)
	old = at4R6BondRe.ReplaceAllString(old, "")
	if bad := check(old); len(bad) == 0 {
		t.Fatalf("BOND: the round-5 sidecar sentence passed the check")
	}
	t.Logf("AUD-ATT4-R6-03 fixed: maxcb %d caps cb (c<i>cb = %d on every ReClaim); b grows to %d = (maxrc + 1) * cb with maxrc %d, then resets to %d; stated in the sidecar",
		maxcb, cb, top, maxrc, b)
}
