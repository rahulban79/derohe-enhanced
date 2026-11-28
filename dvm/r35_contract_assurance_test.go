package dvm

// R35 GT-B152 (R35-GT27; GT-R35-O16) contract assurance beyond agent re-audits. D-21 NON-CONSENSUS: tests and a NEW
// candidate contract source only; no DVM semantics, gas table or chain code is changed, and no installed contract
// file is edited.
//
//   TestR35AuditV34RA101ShiftedParse  the RA1-01 shifted parse (dvm/r34_pool_v4_ra_test.go) ported to gt_audit v3.4
//                                     Work and WorkParent (gametheory/contracts/r34/gt_audit_v34.bas wproc, installed
//                                     on mainnet as r34e-mainnet-v4): the verdict on v3.4, and the fix in the v3.5
//                                     CANDIDATE gametheory/contracts/r35/gt_audit_v35.bas (pool v4's start anchor
//                                     `115 IF q != 112 + hvl(h)`), whose true parse and parent walk-back still prove
//   TestR35AttestV4Random             seeded random call sequences over every gt_attest v4 entrypoint; after EVERY call
//                                     the full held-DERO identity (below), owed / treasury never wrap, minted == sum of
//                                     k x reward over minted claims; at the end a drain leaves held == burned
//   TestR35AttestV4Exhaustive         bounded-exhaustive call orders: every sequence of length <= R35_EXH_DEPTH
//                                     (default 4) over a 9-action alphabet on one claim, the same identity after every
//                                     call and the drain at every leaf
//
// The gt_attest v4 identity, derived from the source (r34/gt_attest_v4.bas Finalize / jclaim / cclaim):
//   held = treasury + burned + owed + sum st_<juror>
//          + sum over claims i of: s 0 -> b; s 1 -> b + nx x cb + cw; s >= 2 -> sum w of jurors not yet settled
//            (no z mark) + (cuts - paid while nz < nj)
// GT_ATTEST_V4_SRC (as in r34_attest_v4_test.go) names a planted mutant for the mutation runs.

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strconv"
	"testing"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/cryptography/crypto"
	"golang.org/x/crypto/sha3"
)

const r35V35File = "r35/gt_audit_v35.bas"

// r35ShiftV34 is p4ShiftBlock with every true miniblock's byte 32 (the shifted miniblock's flags byte) set to 0x41:
// v3.4 wproc (unlike pool v3 pproc) checks the version nibble of each flags byte (line 235), so the shifted window
// needs version 1, not final; byte 32 is the miner-free tag/nonce field of the true miniblock. Every shifted credit
// field is the attacker's tag (true mb1..mb9 KeyHash bytes 0..7 and tx0 bytes 15..22, as in p4ShiftBlock).
func r35ShiftV34(t *testing.T, h uint64, tag string, tip []byte) *plBlock {
	t.Helper()
	b := p4ShiftBlock(t, h, tag, tip)
	raw := append([]byte{}, b.raw...)
	p := len(raw) - 32 - 1
	q := p - 48*10 - 1
	for i := 0; i < 10; i++ {
		raw[q+1+48*i+32] = 0x41
	}
	var bl block.Block
	if err := bl.Deserialize(raw); err != nil || len(bl.Tx_hashes) != 1 || len(bl.MiniBlocks) != 10 {
		t.Fatalf("v3.4 attack block: Go decoder: %v", err)
	}
	id := sha3.Sum256(raw)
	var blid crypto.Hash
	copy(blid[:], id[:])
	return &plBlock{hx: hex.EncodeToString(raw), id: blid, ntx: 1, raw: raw}
}

func r35Work(w *gtWorld, sc crypto.Hash, at uint64, entry string, h uint64, b *plBlock, ntx uint64) error {
	var later crypto.Hash
	later[0], later[1], later[2] = 0x35, byte(h), byte(at)
	_, _, err := w.runAt(sc, later, at, entry, "other", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", ntx))
	return err
}

func r35Tip(w *gtWorld, sc crypto.Hash, h uint64) string {
	s, _ := w.read(sc, fmt.Sprintf("tip%d", h)).(string)
	return s
}

// TestR35AuditV34RA101ShiftedParse: RA1-01 on gt_audit v3.4 Work and WorkParent.
//
//	v3.4  CONFIRMED: a whole-block miner's 1-tx block parsed with claimed ntx 0 is accepted by Work (and, as a parent,
//	      by WorkParent); the stored tip is fake, so the true parent's walk-back is refused for good, the true parse
//	      is refused (height marked proven), and the attacker's tag gets 10 credits (a true block credits at most 9:
//	      the final miniblock never counts)
//	v3.5  FIXED by the start anchor: the shifted parse is refused on both entrypoints, the true one is accepted and
//	      the parent proves through its tip
func TestR35AuditV34RA101ShiftedParse(t *testing.T) {
	h := r33E1*r33Len + 50
	for _, file := range []string{v34File, r35V35File} {
		v35 := file == r35V35File
		// Work: the attack block is the anchored block itself
		w, sc := v34Ready(t, file, 8, 1, "A", "other")
		tag := w.poolTag("A")
		e := h / w.readU(sc, "pwin")
		parent := p4GrindParent(t, h-1, 0x01)
		atk := r35ShiftV34(t, h, tag, parent.id[:])
		if _, _, err := w.runAt(sc, atk.id, h, "Anchor", "other", 0); err != nil {
			t.Fatalf("anchor: %v", err)
		}
		shifted := r35Work(w, sc, h+1, "Work", h, atk, 0)
		if !v35 {
			if shifted != nil {
				t.Fatalf("RA1-01 on v3.4 Work: the shifted parse was refused (%v): the port does not reproduce the PoC", shifted)
			}
			if tp := r35Tip(w, sc, h); tp == string(parent.id[:]) || len(tp) != 32 {
				t.Fatalf("RA1-01 v3.4 Work: the stored tip is the true parent")
			}
			if c := w.readU(sc, fmt.Sprintf("w%d_%s", e, tag)); c != 10 {
				t.Fatalf("RA1-01 v3.4 Work: attacker credits %d, want 10 (the shifted window has no final miniblock)", c)
			}
			if r35Work(w, sc, h+2, "Work", h, atk, 1) == nil {
				t.Fatalf("v3.4: the true parse was accepted after the shifted one")
			}
			if r35Work(w, sc, h+2, "WorkParent", h-1, parent, 0) == nil {
				t.Fatalf("v3.4: the walk-back passed a fake tip")
			}
			t.Logf("RA1-01 CONFIRMED on gt_audit v3.4 Work: ntx 0 for a 1-tx block accepted, fake tip, 10 credits to the attacker's tag, true parse and true parent refused")
		} else {
			if shifted == nil {
				t.Fatalf("RA1-01 not fixed: v3.5 Work accepted the shifted parse")
			}
			if err := r35Work(w, sc, h+1, "Work", h, atk, 1); err != nil {
				t.Fatalf("v3.5 refused the true parse: %v", err)
			}
			if r35Tip(w, sc, h) != string(parent.id[:]) {
				t.Fatalf("v3.5: the stored tip is not the true parent")
			}
			if err := r35Work(w, sc, h+2, "WorkParent", h-1, parent, 0); err != nil {
				t.Fatalf("v3.5: the true parent does not prove through the tip: %v", err)
			}
		}
		// WorkParent: the attack block is the PARENT of an honest proven child
		w2, sc2 := v34Ready(t, file, 8, 1, "A", "other")
		tag2 := w2.poolTag("A")
		grand := p4GrindParent(t, h-2, 0x01)
		atkP := r35ShiftV34(t, h-1, tag2, grand.id[:])
		child := p4Synth10(t, h, nil, 0, atkP.id[:], 1)
		if _, _, err := w2.runAt(sc2, child.id, h, "Anchor", "other", 0); err != nil {
			t.Fatalf("anchor child: %v", err)
		}
		if err := r35Work(w2, sc2, h+1, "Work", h, child, 1); err != nil {
			t.Fatalf("%s: the honest child does not prove: %v", file, err)
		}
		shiftedP := r35Work(w2, sc2, h+2, "WorkParent", h-1, atkP, 0)
		if !v35 {
			if shiftedP != nil {
				t.Fatalf("RA1-01 on v3.4 WorkParent: the shifted parse was refused (%v)", shiftedP)
			}
			if tp := r35Tip(w2, sc2, h-1); tp == string(grand.id[:]) || len(tp) != 32 {
				t.Fatalf("RA1-01 v3.4 WorkParent: the stored tip is the true grandparent")
			}
			if r35Work(w2, sc2, h+3, "WorkParent", h-2, grand, 0) == nil {
				t.Fatalf("v3.4: the walk-back to the grandparent passed a fake tip")
			}
			t.Logf("RA1-01 CONFIRMED on gt_audit v3.4 WorkParent: the shifted parent parse is accepted and ends the walk-back")
		} else {
			if shiftedP == nil {
				t.Fatalf("RA1-01 not fixed: v3.5 WorkParent accepted the shifted parse")
			}
			if err := r35Work(w2, sc2, h+2, "WorkParent", h-1, atkP, 1); err != nil {
				t.Fatalf("v3.5 WorkParent refused the true parse: %v", err)
			}
			if err := r35Work(w2, sc2, h+3, "WorkParent", h-2, grand, 0); err != nil {
				t.Fatalf("v3.5: the grandparent does not prove through the tip: %v", err)
			}
			t.Logf("RA1-01 FIXED in the v3.5 candidate: shifted parses refused on Work and WorkParent, true parses and walk-backs prove")
		}
	}
}

// ---------------------------------------------------------------- gt_attest v4 identity

var r35AtJurors = []string{"j1", "j2", "j3"}

func r35I64(w *gtWorld, sc crypto.Hash, key string) int64 {
	v, ok := w.vOptU(sc, key)
	if !ok {
		return 0
	}
	return int64(v)
}

// r35AtLiability is the right-hand side of the identity (see the file header). Its error names the broken term.
func r35AtLiability(w *gtWorld, sc crypto.Hash) (int64, uint64) {
	sum := r35I64(w, sc, "treasury") + r35I64(w, sc, "burned") + r35I64(w, sc, "owed")
	for _, j := range r35AtJurors {
		sum += r35I64(w, sc, "st"+w.raw(j))
	}
	var minted uint64
	nc := w.readU(sc, "nc")
	for i := uint64(0); i < nc; i++ {
		p := "c" + strconv.FormatUint(i, 10)
		s := w.readU(sc, p+"s")
		switch {
		case s == 0:
			sum += r35I64(w, sc, p+"b")
		case s == 1:
			sum += r35I64(w, sc, p+"b") + r35I64(w, sc, p+"nx")*r35I64(w, sc, p+"cb") + r35I64(w, sc, p+"cw")
		default:
			if s == 2 {
				minted += w.readU(sc, p+"k") * w.readU(sc, "reward")
			}
			nj := r35I64(w, sc, p+"nj")
			for k := int64(0); k < nj; k++ {
				who, _ := w.read(sc, p+"j"+strconv.FormatInt(k, 10)).(string)
				if !w.vExists(sc, p+"z"+who) {
					sum += r35I64(w, sc, p+"w"+who)
				}
			}
			if r35I64(w, sc, p+"nz") < nj {
				sum += r35I64(w, sc, p+"cuts") - r35I64(w, sc, p+"paid")
			}
		}
	}
	return sum, minted
}

// r35AtIdentity fails the test when held != liability, owed / treasury wrapped, or minted != the minted claims.
func r35AtIdentity(w *gtWorld, sc crypto.Hash, what string) {
	w.t.Helper()
	liab, minted := r35AtLiability(w, sc)
	if held := int64(w.held(sc, crypto.ZEROHASH)); held != liab {
		w.t.Fatalf("IDENTITY %s: gt_attest v4 holds %d, treasury + burned + owed + stakes + claim liabilities = %d", what, held, liab)
	}
	for _, k := range []string{"owed", "treasury", "burned"} {
		if w.readU(sc, k) > 1<<62 {
			w.t.Fatalf("WRAP %s: %s = %d", what, k, w.readU(sc, k))
		}
	}
	if got := w.readU(sc, "minted"); got != minted {
		w.t.Fatalf("MINTED %s: minted %d, sum k x reward over minted claims %d", what, got, minted)
	}
}

// r35AtDrain settles everything a participant can settle (far past every window) and requires held == burned:
// nothing but the burned counter can stay in the contract (liveness).
func r35AtDrain(w *gtWorld, sc crypto.Hash, what string) {
	w.t.Helper()
	w.at(w.s.height + 50000)
	nc := w.readU(sc, "nc")
	for i := uint64(0); i < nc; i++ {
		_ = w.call(sc, "Finalize", "other", 0, nil, gtU("i", i))
		r35AtIdentity(w, sc, what+" drain Finalize")
	}
	for i := uint64(0); i < nc; i++ {
		p := "c" + strconv.FormatUint(i, 10)
		nx := w.readU(sc, p+"nx")
		for n := uint64(0); n < nx; n++ {
			_ = w.call(sc, "ClaimChallengerFor", "other", 0, nil, gtU("i", i), gtU("n", n))
		}
		if nj, ok := w.vOptU(sc, p+"nj"); ok {
			for k := uint64(0); k < nj; k++ {
				_ = w.call(sc, "ClaimJurorFor", "other", 0, nil, gtU("i", i), gtU("k", k))
			}
		}
		r35AtIdentity(w, sc, what+" drain claims")
	}
	for _, j := range r35AtJurors {
		if st, ok := w.vOptU(sc, "st"+w.raw(j)); ok && st > 0 {
			w.must(sc, "Unstake", j, 0, nil, gtU("amount", st))
		}
	}
	if tr := w.readU(sc, "treasury"); tr > 0 {
		w.must(sc, "WithdrawTreasury", "owner", 0, nil, gtU("amount", tr))
	}
	r35AtIdentity(w, sc, what+" drained")
	if held, b := w.held(sc, crypto.ZEROHASH), w.readU(sc, "burned"); held != b || w.readU(sc, "owed") != 0 {
		w.t.Fatalf("LIVENESS %s: after the drain the contract holds %d, burned %d, owed %d", what, held, b, w.readU(sc, "owed"))
	}
}

// r35At is one random-test world: claimants miner / miner2, challengers chal / chal2, jurors j1..j3.
type r35At struct {
	w     *gtWorld
	sc    crypto.Hash
	votes map[string]uint64 // "<i>/<juror>" -> committed vote
	okc   map[string]int    // entrypoint -> calls that committed (RETURN 0)
	lc    map[string]uint64 // last claimed upto per claimant
}

func r35AtNew(t *testing.T) *r35At {
	w, sc := at4Ready(t, "miner2", "chal2")
	return &r35At{w: w, sc: sc, votes: map[string]uint64{}, lc: map[string]uint64{}, okc: map[string]int{}}
}

// done counts a committed call; it returns true when err is nil.
func (a *r35At) done(entry string, err error) bool {
	if err == nil {
		a.okc[entry]++
	}
	return err == nil
}

func (a *r35At) salt(i uint64, j string) string { return fmt.Sprintf("r35-%d-%s", i, j) }

func (a *r35At) pick(r *rand.Rand, xs []string) string { return xs[r.Intn(len(xs))] }

// step makes one random call (most well-formed, some deliberately off); the call may revert.
func (a *r35At) step(r *rand.Rand) string {
	w, sc := a.w, a.sc
	nc := w.readU(sc, "nc")
	ci := func() uint64 {
		if nc == 0 {
			return 0
		}
		if r.Intn(8) == 0 {
			return nc // out of range
		}
		if r.Intn(10) < 7 { // mostly one of the newest claims: their windows are still open
			k := 3
			if int(nc) < k {
				k = int(nc)
			}
			return nc - 1 - uint64(r.Intn(k))
		}
		return uint64(r.Intn(int(nc)))
	}
	switch op := r.Intn(16); op {
	case 0:
		w.at(w.s.height + uint64(1+r.Intn(150)))
		return "advance"
	case 14, 15: // time-directed: into the commit (14) or the reveal (15) window of a random claim, never backwards
		if nc == 0 {
			return "advance"
		}
		h0, _ := w.vOptU(sc, "c"+strconv.FormatUint(uint64(r.Intn(int(nc))), 10)+"h")
		to := h0 + w.readU(sc, "window") + uint64(r.Intn(int(w.readU(sc, "commitw"))))
		if op == 15 {
			to = h0 + w.readU(sc, "window") + w.readU(sc, "commitw") + 1 + uint64(r.Intn(int(w.readU(sc, "revealw"))))
		}
		if to > w.s.height {
			w.at(to)
		}
		return "advance-window"
	case 1:
		j := a.pick(r, r35AtJurors)
		a.done("Stake", w.call(sc, "Stake", j, uint64(50000+r.Intn(400000)), nil))
		return "Stake"
	case 2:
		j := a.pick(r, r35AtJurors)
		st, _ := w.vOptU(sc, "st"+w.raw(j))
		amt := uint64(0)
		if st > 0 && r.Intn(3) == 0 { // a juror mostly keeps its stake (else no vote ever reaches minstake)
			amt = 1 + uint64(r.Int63n(int64(st)))
		}
		a.done("Unstake", w.call(sc, "Unstake", j, 0, nil, gtU("amount", amt)))
		return "Unstake"
	case 3:
		m := a.pick(r, []string{"miner", "miner2"})
		h := w.s.height
		from := a.lc[m] + 1 + uint64(r.Intn(5))
		if h > 500 && from < h-500 {
			from = h - 500 + uint64(r.Intn(5)) // inside maxage
		}
		if from+10 >= h {
			w.at(from + 20)
			h = w.s.height
		}
		upto := from + uint64(r.Intn(10))
		k := uint64(1 + r.Intn(30))
		if k > (upto-from+1)*9 {
			k = (upto - from + 1) * 9
		}
		dep := k * w.readU(sc, "bond")
		if r.Intn(10) == 0 {
			dep++ // off by one: must revert
		}
		if a.done("Claim", w.call(sc, "Claim", m, dep, nil, gtU("from", from), gtU("upto", upto), gtU("k", k))) {
			a.lc[m] = upto
		}
		return "Claim"
	case 4:
		i := ci()
		cb, _ := w.vOptU(sc, "c"+strconv.FormatUint(i, 10)+"cb")
		a.done("Challenge", w.call(sc, "Challenge", a.pick(r, []string{"chal", "chal2", "j1"}), cb, nil, gtU("i", i)))
		return "Challenge"
	case 5:
		i, j := ci(), a.pick(r, r35AtJurors)
		v := uint64(r.Intn(2))
		if a.done("CommitVote", w.call(sc, "CommitVote", j, 0, nil, gtU("i", i), gtS("h", at4CommitVote(sc, i, v, a.salt(i, j), w.gtAuditAddr(j))))) {
			a.votes[fmt.Sprintf("%d/%s", i, j)] = v
		}
		return "CommitVote"
	case 6:
		i, j := ci(), a.pick(r, r35AtJurors)
		if len(a.votes) > 0 && r.Intn(4) > 0 { // mostly a committed vote, half the time moving into its reveal window
			keys := make([]string, 0, len(a.votes))
			for k := range a.votes {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			k := keys[r.Intn(len(keys))]
			fmt.Sscanf(k, "%d/%s", &i, &j)
			if r.Intn(2) == 0 {
				h0, _ := w.vOptU(sc, "c"+strconv.FormatUint(i, 10)+"h")
				if to := h0 + w.readU(sc, "window") + w.readU(sc, "commitw") + 1 + uint64(r.Intn(int(w.readU(sc, "revealw")))); to > w.s.height {
					w.at(to)
				}
			}
		}
		v, ok := a.votes[fmt.Sprintf("%d/%s", i, j)]
		if !ok || r.Intn(6) == 0 {
			v = uint64(r.Intn(2))
		}
		a.done("RevealVote", w.call(sc, "RevealVote", j, 0, nil, gtU("i", i), gtU("vote", v), gtS("salt", a.salt(i, j))))
		return "RevealVote"
	case 7:
		a.done("Finalize", w.call(sc, "Finalize", "other", 0, nil, gtU("i", ci())))
		return "Finalize"
	case 8:
		a.done("ClaimChallenger", w.call(sc, "ClaimChallenger", a.pick(r, []string{"chal", "chal2", "j1"}), 0, nil, gtU("i", ci())))
		return "ClaimChallenger"
	case 9:
		a.done("ClaimJuror", w.call(sc, "ClaimJuror", a.pick(r, r35AtJurors), 0, nil, gtU("i", ci())))
		return "ClaimJuror"
	case 10:
		a.done("ClaimChallengerFor", w.call(sc, "ClaimChallengerFor", "other", 0, nil, gtU("i", ci()), gtU("n", uint64(r.Intn(3)))))
		return "ClaimChallengerFor"
	case 11:
		a.done("ClaimJurorFor", w.call(sc, "ClaimJurorFor", "other", 0, nil, gtU("i", ci()), gtU("k", uint64(r.Intn(3)))))
		return "ClaimJurorFor"
	case 12:
		i := ci()
		p := "c" + strconv.FormatUint(i, 10)
		b, _ := w.vOptU(sc, p+"b")
		cb, _ := w.vOptU(sc, p+"cb")
		g, _ := w.vOptU(sc, p+"g")
		dep := b + cb
		if g >= w.readU(sc, "maxrc") {
			dep = cb
		}
		m, _ := w.read(sc, p+"m").(string)
		who := "miner"
		if m == w.raw("miner2") {
			who = "miner2"
		}
		a.done("ReClaim", w.call(sc, "ReClaim", who, dep, nil, gtU("i", i)))
		return "ReClaim"
	default:
		tr := w.readU(sc, "treasury")
		amt := tr
		if r.Intn(3) == 0 {
			amt = tr + 1
		}
		a.done("WithdrawTreasury", w.call(sc, "WithdrawTreasury", "owner", 0, nil, gtU("amount", amt)))
		return "WithdrawTreasury"
	}
}

// TestR35AttestV4Random: seeded random sequences (R35_RANDOM_STEPS, default 1,500 calls per seed); over the seeds every
// claim outcome (0 open, 1 challenged, 2 minted, 3 rejected, 4 undecided) must be reached.
func TestR35AttestV4Random(t *testing.T) {
	steps := 1500
	if s, err := strconv.Atoi(os.Getenv("R35_RANDOM_STEPS")); err == nil && s > 0 {
		steps = s
	}
	all := map[uint64]int{}
	for _, seed := range []int64{3501, 3502, 3503} {
		a := r35AtNew(t)
		r := rand.New(rand.NewSource(seed))
		ops := map[string]int{}
		for n := 0; n < steps; n++ {
			op := a.step(r)
			ops[op]++
			r35AtIdentity(a.w, a.sc, fmt.Sprintf("seed %d step %d (%s)", seed, n, op))
		}
		states := map[uint64]int{}
		for i := uint64(0); i < a.w.readU(a.sc, "nc"); i++ {
			states[a.w.readU(a.sc, "c"+strconv.FormatUint(i, 10)+"s")]++
			all[a.w.readU(a.sc, "c"+strconv.FormatUint(i, 10)+"s")]++
		}
		r35AtDrain(a.w, a.sc, fmt.Sprintf("seed %d", seed))
		t.Logf("seed %d: %d calls %v, committed %v; claims by status %v; identity held after every call, drained to burned %d",
			seed, steps, ops, a.okc, states, a.w.readU(a.sc, "burned"))
	}
	for s := uint64(0); s <= 4; s++ {
		if all[s] == 0 {
			t.Fatalf("claim state %d never reached over the seeds (%v): the sequences do not exercise the contract", s, all)
		}
	}
}

// r35ExhActions is the bounded alphabet on ONE claim (index 0) of k = 2 (b = cb = 2 x bond): each action moves the
// height to the window it needs, so every order is a legal schedule attempt.
var r35ExhActions = []string{"Stake", "Claim", "Challenge", "Commit", "Reveal", "Finalize", "ClaimJuror", "ClaimChallenger", "Unstake"}

func r35ExhDo(a *r35At, act string, base uint64) {
	w, sc := a.w, a.sc
	adv := func(h uint64) {
		if w.s.height < h {
			w.at(h)
		}
	}
	switch act {
	case "Stake":
		_ = w.call(sc, "Stake", "j1", 200000, nil)
	case "Claim":
		_ = w.call(sc, "Claim", "miner", 2*w.readU(sc, "bond"), nil, gtU("from", base-20), gtU("upto", base-11), gtU("k", 2))
	case "Challenge":
		_ = w.call(sc, "Challenge", "chal", 2*w.readU(sc, "bond"), nil, gtU("i", 0))
	case "Commit":
		_ = w.call(sc, "CommitVote", "j1", 0, nil, gtU("i", 0), gtS("h", at4CommitVote(sc, 0, 0, "x", w.gtAuditAddr("j1"))))
	case "Reveal":
		adv(base + at3Window + at3Commitw + 1)
		_ = w.call(sc, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "x"))
	case "Finalize":
		adv(base + at3Window + at3Commitw + at3Revealw + 1)
		_ = w.call(sc, "Finalize", "other", 0, nil, gtU("i", 0))
	case "ClaimJuror":
		_ = w.call(sc, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	case "ClaimChallenger":
		_ = w.call(sc, "ClaimChallenger", "chal", 0, nil, gtU("i", 0))
	case "Unstake":
		if st, ok := w.vOptU(sc, "st"+w.raw("j1")); ok && st > 0 {
			_ = w.call(sc, "Unstake", "j1", 0, nil, gtU("amount", st))
		}
	}
}

// TestR35AttestV4Exhaustive: every action sequence of length 1..d over r35ExhActions (9^1 + ... + 9^d sequences;
// d = 4 by default, R35_EXH_DEPTH overrides), each on a fresh contract: the identity after every call and the drain
// at the end of every sequence. The final claim states are reported; states 0 (open), 1 (challenged) and 2 (minted)
// must be reached at depth 4 (3 rejected needs Stake, Claim, Challenge, Commit, Reveal, Finalize: depth >= 6, which
// R35_EXH_DEPTH=6 runs; the random test reaches every state).
func TestR35AttestV4Exhaustive(t *testing.T) {
	d := 4
	if s, err := strconv.Atoi(os.Getenv("R35_EXH_DEPTH")); err == nil && s > 0 {
		d = s
	}
	var seqs [][]string
	var gen func(pre []string)
	gen = func(pre []string) {
		if len(pre) > 0 {
			seqs = append(seqs, append([]string{}, pre...))
		}
		if len(pre) == d {
			return
		}
		for _, x := range r35ExhActions {
			gen(append(pre, x))
		}
	}
	gen(nil)
	seen := map[uint64]int{}
	for n, seq := range seqs {
		a := r35AtNew(t)
		base := uint64(1000)
		a.w.at(base)
		for k, act := range seq {
			r35ExhDo(a, act, base)
			r35AtIdentity(a.w, a.sc, fmt.Sprintf("sequence %d %v step %d", n, seq, k))
		}
		if a.w.readU(a.sc, "nc") > 0 {
			seen[a.w.readU(a.sc, "c0s")]++
		}
		r35AtDrain(a.w, a.sc, fmt.Sprintf("sequence %d %v", n, seq))
	}
	t.Logf("bounded-exhaustive gt_attest v4: %d sequences (depth <= %d over %d actions), identity after every call and the drain at every leaf; final claim states %v",
		len(seqs), d, len(r35ExhActions), seen)
	for _, s := range []uint64{0, 1, 2} {
		if seen[s] == 0 {
			t.Fatalf("claim state %d never reached: the alphabet does not cover the contract", s)
		}
	}
}
