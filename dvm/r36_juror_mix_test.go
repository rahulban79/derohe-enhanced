package dvm

// R36 GT-B158 (child rft; GT-B1 / GT-B126 juror-mix measurement): the M1 juror game on gt_attest v4
// (gametheory/contracts/r34/gt_attest_v4.bas), measured in-process. For each juror mix (10 jurors of equal stake; h
// honest jurors vote the truth, l colluding jurors vote against it, z lazy jurors commit and never reveal) two disputes
// are played on a fresh deployment, one on an honest claim (the correct outcome is UPHELD, win 1) and one on an
// over-claim (REJECTED, win 0). Every juror then settles with ClaimJuror and the challenger pulls its due.
//
// Measured per mix: whether each outcome is correct, every juror's net (stake returned + pay - stake committed, read
// from contract storage: st<key> and c<i>paid), and conservation (at4Conserve). The test asserts the contract's rules
// as the econsim M1 juror model states them (harness/gametheory/econsim.py m1_juror): the stake-weighted majority of
// REVEALED votes decides (a tie is undecided, win 2); a coherent juror receives floor(pot * w / cwin) with
// pot = (cw - cwin) * slash / 100; an incoherent or unrevealed juror loses ceil(w * slash / 100); on a tie nobody is paid.
// GT_JUROR_MIX_OUT names a JSON file for the measurements (harness/gametheory/juror_mix.py compares them with the
// econsim replicator and writes harness/runtime/gt_juror_mix_dvm.json). GT_ATTEST_V4_SRC (at4Code) installs a planted
// .bas mutant instead (the KAT harness/kat/test_gt_juror_mix_r36.py). D-21 NON-CONSENSUS: a test only.

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

type jmMix struct {
	Name   string `json:"name"`
	Honest int    `json:"honest"`
	Liars  int    `json:"liars"`
	Lazy   int    `json:"lazy"`
}

type jmDispute struct {
	Truth      string  `json:"truth"` // "honest-claim" | "over-claim"
	Win        uint64  `json:"win"`   // 1 upheld, 0 rejected, 2 undecided
	Correct    bool    `json:"correct"`
	Pot        uint64  `json:"pot"`
	Cwin       uint64  `json:"cwin"`
	Coherent   []int64 `json:"coherent_net"`
	Incoherent []int64 `json:"incoherent_net"`
	Lazy       []int64 `json:"lazy_net"`
}

type jmRow struct {
	jmMix
	HonestShare float64     `json:"honest_share"` // honest stake / committed stake
	Disputes    []jmDispute `json:"disputes"`
	QCorrect    float64     `json:"q_correct"`
}

const jmStake = uint64(200000)
const jmN = 10

var jmMixes = []jmMix{
	{"all-honest", 10, 0, 0}, {"h8-l2", 8, 2, 0}, {"h6-l4", 6, 4, 0}, {"h5-l5", 5, 5, 0},
	{"h4-l6", 4, 6, 0}, {"h2-l8", 2, 8, 0}, {"h6-l2-z2", 6, 2, 2}, {"h4-l2-z4", 4, 2, 4},
}

func jmNames() []string {
	out := make([]string, jmN)
	for i := range out {
		out[i] = fmt.Sprintf("jm%d", i)
	}
	return out
}

func jmPlay(t *testing.T, w *gtWorld, scid [32]byte, i, h uint64, mix jmMix, truthVote uint64) jmDispute {
	t.Helper()
	b := 10 * gtBond
	w.at(h)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", h-10), gtU("upto", h-1), gtU("k", 10))
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", i))
	names := jmNames()
	before := map[string]uint64{}
	vote := map[string]uint64{}
	for j, n := range names {
		before[n] = w.stakeOf(scid, n)
		v := truthVote
		if j >= mix.Honest && j < mix.Honest+mix.Liars {
			v = 1 - truthVote
		}
		vote[n] = v
		w.vote4(scid, i, n, v, fmt.Sprintf("s%d-%d", i, j))
	}
	w.at(h + at3Window + at3Commitw + 1)
	for j, n := range names {
		if j >= mix.Honest+mix.Liars {
			continue // lazy: committed, never revealed
		}
		w.must(scid, "RevealVote", n, 0, nil, gtU("i", i), gtU("vote", vote[n]), gtS("salt", fmt.Sprintf("s%d-%d", i, j)))
	}
	w.at(h + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", i))
	p := fmt.Sprintf("c%d", i)
	d := jmDispute{Truth: map[uint64]string{1: "honest-claim", 0: "over-claim"}[truthVote], Win: w.readU(scid, p+"win")}
	d.Correct = d.Win == truthVote
	if d.Win != 2 {
		d.Pot, d.Cwin = w.readU(scid, p+"pot"), w.readU(scid, p+"cwin")
		// the model's pot, independent of the contract: the slashed share of every committed stake that did not win
		win := uint64(mix.Honest)
		if d.Win != truthVote {
			win = uint64(mix.Liars)
		}
		if cwin, pot := win*jmStake, (uint64(jmN)-win)*jmStake*10/100; d.Cwin != cwin || d.Pot != pot {
			t.Fatalf("POT: mix %s truth %d: pot %d cwin %d, the model (cw - cwin) * slash / 100 = %d, cwin %d", mix.Name, truthVote, d.Pot, d.Cwin, pot, cwin)
		}
	}
	// the rule: the stake-weighted majority of revealed votes decides
	hw, lw := uint64(mix.Honest)*jmStake, uint64(mix.Liars)*jmStake
	want := uint64(2)
	if hw > lw {
		want = truthVote
	} else if lw > hw {
		want = 1 - truthVote
	}
	if d.Win != want {
		t.Fatalf("MAJORITY: mix %s truth %d: win %d, the revealed-stake majority gives %d", mix.Name, truthVote, d.Win, want)
	}
	cut := int64((jmStake*10 + 99) / 100) // slash 10 (Initialize line 90)
	for j, n := range names {
		paid0 := w.readU(scid, p+"paid")
		w.must(scid, "ClaimJuror", n, 0, nil, gtU("i", i))
		pay := w.readU(scid, p+"paid") - paid0
		net := int64(w.stakeOf(scid, n)) - int64(before[n]) + int64(pay)
		lazy := j >= mix.Honest+mix.Liars
		coherent := !lazy && d.Win != 2 && vote[n] == d.Win
		switch {
		case d.Win == 2 && !lazy:
			if net != 0 {
				t.Fatalf("TIE: %s revealed on an undecided claim and nets %d, want 0", n, net)
			}
			d.Coherent = append(d.Coherent, net)
		case coherent:
			if exp := int64(d.Pot * jmStake / d.Cwin); net != exp {
				t.Fatalf("COHERENT: %s nets %d, the model floor(pot*w/cwin) = %d (pot %d cwin %d)", n, net, exp, d.Pot, d.Cwin)
			}
			d.Coherent = append(d.Coherent, net)
		default:
			if net != -cut {
				t.Fatalf("SLASH: %s (lazy %v) nets %d, the model -ceil(w*slash/100) = %d", n, lazy, net, -cut)
			}
			if lazy {
				d.Lazy = append(d.Lazy, net)
			} else {
				d.Incoherent = append(d.Incoherent, net)
			}
		}
	}
	w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", i))
	at4Conserve(w, scid, 0, names...)
	return d
}

func TestR36JurorMixAttestV4(t *testing.T) {
	var rows []jmRow
	for _, mix := range jmMixes {
		w, scid := at4Ready(t, jmNames()...)
		for _, n := range jmNames() {
			w.must(scid, "Stake", n, jmStake, nil)
		}
		row := jmRow{jmMix: mix, HonestShare: float64(mix.Honest) / float64(jmN)}
		row.Disputes = append(row.Disputes, jmPlay(t, w, scid, 0, 1000, mix, 1))
		// the second dispute: every juror's stake is whole again only if it was coherent; re-stake to jmStake so the
		// weights of the second dispute equal the first (a slashed juror tops up its cut)
		for _, n := range jmNames() {
			if s := w.stakeOf(scid, n); s < jmStake {
				w.must(scid, "Stake", n, jmStake-s, nil)
			} else if s > jmStake {
				w.must(scid, "Unstake", n, 0, nil, gtU("amount", s-jmStake))
			}
		}
		row.Disputes = append(row.Disputes, jmPlay(t, w, scid, 1, 3000, mix, 0))
		c := 0
		for _, d := range row.Disputes {
			if d.Correct {
				c++
			}
		}
		row.QCorrect = float64(c) / float64(len(row.Disputes))
		rows = append(rows, row)
		t.Logf("juror mix %-9s honest %.1f: q_correct %.2f, wins %d/%d, pot %d", mix.Name, row.HonestShare, row.QCorrect,
			row.Disputes[0].Win, row.Disputes[1].Win, row.Disputes[0].Pot)
	}
	if p := os.Getenv("GT_JUROR_MIX_OUT"); p != "" {
		b, _ := json.MarshalIndent(map[string]interface{}{"contract": at4File, "stake": jmStake, "jurors": jmN, "slash": 10, "mixes": rows}, "", " ")
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatalf("GT_JUROR_MIX_OUT: %v", err)
		}
	}
}
