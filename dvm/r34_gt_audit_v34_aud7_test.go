package dvm

// r34e independent audit round 5 of gt_audit v3.4 (R5D-01) and the auditor's overlap PoC, turned into regressions:
//   R5D-01 FIXED: the --audit-work-depth help text of playbooks/gt_cycle.py (cited by the sidecar's PROOF COST) still
//          gave the per-proof storage from before the R2D-01 re-measure (~1,435-1,451) and no ntx-280 figure. It now
//          states the measured first WorkParent, the 9-tag Work and the fresh-state ntx-280 worst; r5dCycleHelp fails
//          when any of them differs from the measurement or a stale figure is back.
//   TestR34EAuditOverlapTransferConserve: the auditor's round-1 PoC (3 overlapping rounds, pending owner, conservation
//          after every call), kept as a regression; it passed as written.

import (
	"fmt"
	mrand "math/rand"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// r5dHelp returns the joined help string of gt_cycle.py --audit-work-depth (adjacent Python literals concatenated).
func r5dHelp(src string) (string, error) {
	g := regexp.MustCompile(`(?s)ap\.add_argument\('--audit-work-depth',.*?help=((?:'[^']*'\s*)+)\)`).FindStringSubmatch(src)
	if g == nil {
		return "", fmt.Errorf("--audit-work-depth add_argument not found")
	}
	var b strings.Builder
	for _, l := range regexp.MustCompile(`'([^']*)'`).FindAllStringSubmatch(g[1], -1) {
		b.WriteString(l[1])
	}
	return b.String(), nil
}

// r5dCycleHelp checks the help figures against the measurement: first WorkParent, 9-tag Work, fresh-state ntx-280 worst.
func r5dCycleHelp(src string, first, work9, worst uint64) error {
	h, err := r5dHelp(src)
	if err != nil {
		return err
	}
	for _, stale := range []string{"1,435", "1,451", "1435", "1451"} {
		if strings.Contains(h, stale) {
			return fmt.Errorf("stale figure %s in the help text", stale)
		}
	}
	g := regexp.MustCompile(`~1,300-1,500 storage gas at small ntx \(measured: first WorkParent ([0-9,]+), a 9-tag Work ([0-9,]+)\), up to ([0-9,]+) at ntx 280 \(fresh-state worst\); see gt_audit_v34\.md PROOF COST`).FindStringSubmatch(h)
	if g == nil {
		return fmt.Errorf("help sentence not found: %q", h)
	}
	for i, w := range []uint64{first, work9, worst} {
		if g[i+1] != r34Comma(w) {
			return fmt.Errorf("help figure %d is %s, measured %s", i, g[i+1], r34Comma(w))
		}
	}
	if first < 1300 || first > 1500 || work9 < 1300 || work9 > 1500 {
		return fmt.Errorf("measured %d / %d outside the stated ~1,300-1,500", first, work9)
	}
	return nil
}

// r5dWork9 measures one Work of a 10-miniblock block with 9 distinct tags at small ntx (TestR34V34GasBudget's block).
func r5dWork9(t *testing.T) uint64 {
	t.Helper()
	users := r33Names("g", 9)
	w, sc := v34Ready(t, v34File, 32, 1, append(users, "other")...)
	tags := make([]string, 9)
	for i := range tags {
		tags[i] = w.poolTag(users[i])
	}
	blk := v34Block(t, r33LoadBlocks(t)[0], 140, tags, tags[0], make([]byte, 32))
	if _, _, err := w.runAt(sc, blk.id, 140, "Anchor", "other", 0); err != nil {
		t.Fatal(err)
	}
	var later crypto.Hash
	later[0], later[1], later[2] = 140, 0, 0x34
	_, gs, err := w.runAt(sc, later, 190, "Work", "other", 20000, gtU("h", 140), gtS("hx", blk.hx), gtU("ntx", blk.ntx))
	if err != nil {
		t.Fatal(err)
	}
	return gs
}

// R5D-01 FIXED. The gt_cycle.py help states the measured per-proof storage; stale and drifted figures are refused.
func TestR34EAuditR5CycleHelpWorkFigures(t *testing.T) {
	m := r2dMeasure(t)
	w9 := r5dWork9(t)
	b, err := os.ReadFile("../playbooks/gt_cycle.py")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if err := r5dCycleHelp(src, m.first, w9, m.worst); err != nil {
		t.Fatalf("R5D-01: %v", err)
	}
	if err := r2dSidecarWork(r2dMD(t), m); err != nil { // the sidecar the help points at agrees with the same measurement
		t.Fatalf("R5D-01 sidecar: %v", err)
	}
	md := strings.Join(strings.Fields(r2dMD(t)), " ")
	if !strings.Contains(md, "storage "+r34Comma(w9)+"; gated Enter") {
		t.Fatalf("R5D-01: the sidecar's 9-tag Work storage is not the measured %d", w9)
	}
	// the check catches the audited stale text and a drift of each figure (planted back one at a time)
	for _, c := range [][2]string{
		{"~1,300-1,500 storage gas at small ntx (measured: '", "~1,435-1,451 storage gas, AUD2-03 (measured: '"},
		{"first WorkParent " + r34Comma(m.first), "first WorkParent 1,435"},
		{"a 9-tag Work " + r34Comma(w9), "a 9-tag Work 1,451"},
		{"up to " + r34Comma(m.worst) + " at ntx 280", "up to 19,289 at ntx 280"},
	} {
		if strings.Count(src, c[0]) != 1 {
			t.Fatalf("plant anchor %q not found once", c[0])
		}
		if r5dCycleHelp(strings.Replace(src, c[0], c[1], 1), m.first, w9, m.worst) == nil {
			t.Fatalf("R5D-01: the check accepts %q", c[1])
		}
	}
	t.Logf("R5D-01 FIXED: gt_cycle.py --audit-work-depth help states first WorkParent %s, 9-tag Work %s, ntx-280 worst %s = measured; stale 1,435-1,451 refused",
		r34Comma(m.first), r34Comma(w9), r34Comma(m.worst))
}

func r4ePost(w *gtWorld, sc crypto.Hash, who string, fund uint64, answer, salt string) uint64 {
	w.t.Helper()
	a := w.readU(sc, "na")
	w.must(sc, "Post", who, fund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 150),
		gtS("commit", apSponsorCommit(answer, a, salt)))
	return a
}

// TestR34EAuditOverlapTransferConserve: overlapping rounds, a pending owner, Accept refused while the newest round's
// windows are open, every round's RevealSponsor by its own sponsor, path 0 / 1 / 2 mixes, a key in two rounds,
// conservation after every call, nothing left but burned.
func TestR34EAuditOverlapTransferConserve(t *testing.T) {
	rng := mrand.New(mrand.NewSource(4242))
	for it := 0; it < 30; it++ {
		names := r33Names("E", 8)
		w, sc := v34Ready(t, v34File, 4, uint64(1+rng.Intn(3000)), append(append([]string{}, names...), "P", "other")...)
		good := apAns("good")
		type ent struct {
			a, j uint64
			nm   string
			ans  string
			rev  bool
		}
		var ents []ent
		starts := []uint64{200, 205 + uint64(rng.Intn(10)), 216 + uint64(rng.Intn(5))}
		sponsorReveals := []bool{}
		for r, s := range starts {
			w.at(s)
			b := uint64(1 + rng.Intn(200000))
			a := r4ePost(w, sc, "owner", b, good, "salt")
			if a != uint64(r) {
				t.Fatalf("round index")
			}
			if r == 0 {
				w.must(sc, "Transfer", "owner", 0, nil, gtS("a", w.gtAuditAddr("P")))
			}
			// entrants: random subset, P (pending) may enter too
			pool := append(append([]string{}, names...), "P")
			rng.Shuffle(len(pool), func(i, k int) { pool[i], pool[k] = pool[k], pool[i] })
			n := rng.Intn(5)
			for j := 0; j < n; j++ {
				ans := good
				if rng.Intn(3) == 0 {
					ans = apAns("junk" + pool[j])
				}
				w.at(s + uint64(rng.Intn(21)))
				w.r3pEnter(sc, a, pool[j], ans)
				w.apAuditConserve(sc, "Enter")
				ents = append(ents, ent{a, uint64(j), pool[j], ans, rng.Intn(4) != 0})
			}
			w.mustFail(sc, "Enter", "owner", apBond+w.r3pE(sc, a), nil, "owner", gtU("a", a), gtS("commit", good))
			sponsorReveals = append(sponsorReveals, rng.Intn(3) != 0)
		}
		// Accept refused at every height up to the end of the newest round
		end := starts[2] + 20 + 40
		for h := starts[0]; h <= end; h += 7 {
			if err := w.callAt(sc, h, "Accept", "P", 0); err == nil {
				t.Fatalf("it %d: Accept at %d while round 2 open (end %d)", it, h, end)
			}
		}
		// sponsor reveals (only the current owner can), then reveals, settles
		for r, s := range starts {
			if sponsorReveals[r] {
				w.at(s + 21)
				w.apSponsor(sc, uint64(r), good, "salt")
				w.mustFail(sc, "RevealSponsor", "P", 0, nil, "pending not owner", gtU("a", uint64(r)), gtS("answer", good), gtS("salt", "salt"))
			}
		}
		for _, e := range ents {
			if e.rev {
				w.at(starts[e.a] + 41)
				w.apReveal(sc, e.a, e.j, e.nm, e.ans)
				w.apAuditConserve(sc, "Reveal")
			}
		}
		w.at(end + 1)
		w.must(sc, "Accept", "P", 0, nil)
		for r := range starts {
			w.must(sc, "Settle", "other", 0, nil, gtU("a", uint64(r)))
			w.apAuditConserve(sc, "Settle")
			if s, _ := w.read(sc, w.apKey(uint64(r), "own")).(string); s != w.raw("owner") {
				t.Fatalf("own")
			}
		}
		for _, e := range ents {
			if w.readU(sc, w.apEKey(e.a, e.j, "cr")) > 0 {
				w.mustFail(sc, "Withdraw", "other", 0, nil, "not who", gtU("a", e.a), gtU("j", e.j))
				w.must(sc, "Withdraw", e.nm, 0, nil, gtU("a", e.a), gtU("j", e.j))
				w.mustFail(sc, "Withdraw", e.nm, 0, nil, "twice", gtU("a", e.a), gtU("j", e.j))
				w.apAuditConserve(sc, "Withdraw")
			}
		}
		for r := range starts {
			if w.readU(sc, w.apKey(uint64(r), "sb")) > 0 {
				w.mustFail(sc, "Reclaim", "owner", 0, nil, "old owner", gtU("a", uint64(r)))
				w.must(sc, "Reclaim", "P", 0, nil, gtU("a", uint64(r)))
				w.mustFail(sc, "Reclaim", "P", 0, nil, "twice", gtU("a", uint64(r)))
			}
		}
		if held := w.held(sc, crypto.ZEROHASH); held != w.readU(sc, "burned") {
			t.Fatalf("it %d: SC holds %d, burned %d", it, held, w.readU(sc, "burned"))
		}
		// former owner refused as entrant of the new owner's round
		w.at(end + 10)
		a := r4ePost(w, sc, "P", 1000, good, "s2")
		w.mustFail(sc, "Enter", "owner", apBond+w.r3pE(sc, a), nil, "former owner", gtU("a", a), gtS("commit", good))
		w.mustFail(sc, "Enter", "P", apBond+w.r3pE(sc, a), nil, "owner", gtU("a", a), gtS("commit", good))
	}
	t.Logf("30 random 3-round overlaps with a pending owner: Accept refused through every open window, conservation after every call, only burned left, own = sponsor")
}
