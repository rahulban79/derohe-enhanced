package dvm

// R36 GT-B152 (R35-GT27) bounded-exhaustive call-order tests for every LIVE game-theory contract, the depth-6
// gt_attest v4 exploration and a targeted test for the treasury-ignores-paid mutant. D-21 NON-CONSENSUS: tests only;
// no DVM semantics, gas table, chain code or contract source is changed. Planted .bas mutants are applied to an
// in-memory copy of the source inside the tests.
//
//   TestR36ExhaustivePrizeV32      r34/gt_prize_v32.bas    held == burned + prize + rf + unwithdrawn entries
//   TestR36ExhaustiveServiceV31    r34/gt_service_v31.bas  held == svcLiab31 (treasury + burned + epoch pools)
//   TestR36ExhaustiveAuditV34      r34/gt_audit_v34.bas    held == apAuditLiab; np and credits match a model
//   TestR36ExhaustiveAuditV35      r35/gt_audit_v35.bas    the same alphabet and identity on the R36 live v3.5
//   TestR36ExhaustivePoolV4        r34/gt_pool_v4.bas      held == in - out counters == burned + pools + stk + escrow
//   TestR36ExhaustiveBeaconV3      r34/gt_beacon_v3.bas    every call's outcome and every counter match a model
//   TestR36AttestV4ExhaustiveDeep  r34/gt_attest_v4.bas    R35's 9-action alphabet sharded by first action; at
//                                                          R36_EXH_DEPTH >= 6 every claim state 0..4 must be reached
//   TestR36AttestV4TreasuryNetOfPaid  two jurors, a reject verdict with a paid winner and a cut loser: treasury ==
//                                     cuts - paid, the identity after every call, and the planted
//                                     gm-r35-at4-treasury-ignores-paid caught deterministically (R35: random test only)
//
// Each explorer runs every call sequence of length 1..d (d = R36_EXH_DEPTH, default 3) on a fresh contract and checks
// the contract's identity after EVERY call; then each planted mutant is explored the same way and must be caught
// ("planted defects caught N/N"). Every action moves the height into the window it needs (never backwards), so every
// order is a legal schedule attempt; calls may revert.

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

type r36Inst interface {
	do(act string) error // a violation the action itself detects (an outcome the model did not expect)
	check() error        // the contract identity after the call
	oks() map[string]int // committed calls per action
}

type r36Mut struct{ id, from, to, why string }

type r36Spec struct {
	name, file string
	actions    []string
	fresh      func(t *testing.T, src string) r36Inst
	mutants    []r36Mut
	fullCover  int // at depth >= fullCover every action must commit at least once
}

func r36Depth() int {
	if s, err := strconv.Atoi(os.Getenv("R36_EXH_DEPTH")); err == nil && s > 0 {
		return s
	}
	return 3
}

// r36Explore runs every sequence of length 1..d. stop: return at the first violation (mutant runs); otherwise a
// violation fails the test.
func r36Explore(t *testing.T, sp r36Spec, src string, d int, stop bool) (n int, ok map[string]int, bad error) {
	t.Helper()
	ok = map[string]int{}
	var rec func(pre []string) bool
	rec = func(pre []string) bool {
		for _, a := range sp.actions {
			seq := append(append([]string{}, pre...), a)
			n++
			in := sp.fresh(t, src)
			for k, act := range seq {
				err := in.do(act)
				if err == nil {
					err = in.check()
				}
				if err != nil {
					bad = fmt.Errorf("sequence %v step %d (%s): %v", seq, k, act, err)
					break
				}
			}
			for k, v := range in.oks() {
				ok[k] += v
			}
			if bad != nil {
				if stop {
					return false
				}
				t.Fatalf("%s: %v", sp.name, bad)
			}
			if len(seq) < d && !rec(seq) {
				return false
			}
		}
		return true
	}
	rec(nil)
	return
}

// r36Run: the unmodified source passes at depth d, then every planted mutant is caught at the same depth.
func r36Run(t *testing.T, sp r36Spec) {
	src := gtCodeV3(t, sp.file)
	d := r36Depth()
	n, ok, _ := r36Explore(t, sp, src, d, false)
	var dead []string
	for _, a := range sp.actions {
		if ok[a] == 0 {
			dead = append(dead, a)
		}
	}
	if len(dead) > 0 && d >= sp.fullCover {
		t.Fatalf("%s: actions %v never committed at depth %d: the alphabet does not cover the contract", sp.name, dead, d)
	}
	t.Logf("%s: %d sequences (depth <= %d over %d actions), identity after every call; committed %v; uncommitted %v",
		sp.name, n, d, len(sp.actions), ok, dead)
	caught := 0
	for _, m := range sp.mutants {
		if c := strings.Count(src, m.from); c != 1 {
			t.Fatalf("%s mutant %s: anchor occurs %d times", sp.name, m.id, c)
		}
		mn, _, bad := r36Explore(t, sp, strings.Replace(src, m.from, m.to, 1), d, true)
		if bad == nil {
			t.Errorf("%s mutant %s NOT caught in %d sequences (%s)", sp.name, m.id, mn, m.why)
			continue
		}
		caught++
		t.Logf("%s mutant %s caught after %d sequences: %v", sp.name, m.id, mn, bad)
	}
	t.Logf("%s: planted defects caught %d/%d", sp.name, caught, len(sp.mutants))
	if caught != len(sp.mutants) {
		t.Fatalf("%s: planted defects caught %d/%d", sp.name, caught, len(sp.mutants))
	}
}

// r36Base is the shared bookkeeping of the explorers.
type r36Base struct {
	w  *gtWorld
	sc crypto.Hash
	ok map[string]int
}

func (b *r36Base) oks() map[string]int { return b.ok }

func (b *r36Base) adv(h uint64) {
	if b.w.s.height < h {
		b.w.at(h)
	}
}

func (b *r36Base) note(act string, err error) error {
	if err == nil {
		b.ok[act]++
	}
	return nil
}

func (b *r36Base) u(k string) uint64 { v, _ := b.w.vOptU(b.sc, k); return v }

func (b *r36Base) held() uint64 { return b.w.held(b.sc, crypto.ZEROHASH) }

func r36Install(t *testing.T, w *gtWorld, src, owner string, args ...rpc.Argument) crypto.Hash {
	t.Helper()
	a := append(rpc.Arguments{}, args...)
	a = append(a, gtInstallSCDATA(src)...)
	scid, _, _, err := w.s.SCInstall(src, map[crypto.Hash]uint64{}, a, w.addr[owner], config.MAX_STORAGE_GAS_ATOMIC_UNITS)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	return scid
}

// ---------------------------------------------------------------- gt_prize v3.2

type r36Prize struct{ r36Base }

func r36PrizeFresh(t *testing.T, src string) r36Inst {
	w := gtNew(t, "owner", "sponsor", "p1", "p2", "x")
	w.at(100)
	sc := r36Install(t, w, src, "owner")
	w.must(sc, "Freeze", "owner", 0, nil) // rs = 101, commitw 10, revealw 20, no MAT
	return &r36Prize{r36Base{w: w, sc: sc, ok: map[string]int{}}}
}

func (p *r36Prize) idx(name string, r uint64) uint64 { return p.u("in" + apU(r) + p.w.raw(name)) }

func (p *r36Prize) do(act string) error {
	w, sc := p.w, p.sc
	rd, rs := p.u("rd"), p.u("rs")
	t := rs + p.u("commitw")
	last := rd
	if rd > 0 {
		last = rd - 1
	}
	switch act {
	case "Fund":
		return p.note(act, w.call(sc, "Fund", "sponsor", 5000, nil))
	case "Enter1", "Enter2":
		who, num := "p1", uint64(7)
		if act == "Enter2" {
			who, num = "p2", 3
		}
		p.adv(rs)
		dep := p.u("rbond") + p.u("fee") + p.u("minp") + 500
		return p.note(act, w.call(sc, "Enter", who, dep, nil, gtS("commit", apCommitNum(num, "s-"+who, w.gtAuditAddr(who)))))
	case "Reveal1", "Reveal2":
		who, num := "p1", uint64(7)
		if act == "Reveal2" {
			who, num = "p2", 3
		}
		p.adv(t + 1)
		return p.note(act, w.call(sc, "Reveal", who, 0, nil, gtU("j", p.idx(who, rd)), gtU("num", num), gtS("salt", "s-"+who)))
	case "Draw":
		p.adv(t + p.u("revealw") + 1)
		return p.note(act, w.call(sc, "Draw", "x", 0, nil))
	case "Wd1", "Wd2":
		who := "p1"
		if act == "Wd2" {
			who = "p2"
		}
		return p.note(act, w.call(sc, "Withdraw", who, 0, nil, gtU("r", last), gtU("j", p.idx(who, last))))
	case "Refund":
		return p.note(act, w.call(sc, "RefundFund", "sponsor", 0, nil, gtU("r", last)))
	}
	return fmt.Errorf("unknown action %s", act)
}

func (p *r36Prize) check() error {
	if held, liab := p.held(), pzcLiab(p.w, p.sc); held != liab {
		return fmt.Errorf("gt_prize v3.2 holds %d, burned + prize + rf + entries = %d", held, liab)
	}
	return nil
}

func TestR36ExhaustivePrizeV32(t *testing.T) {
	r36Run(t, r36Spec{name: "gt_prize v3.2", file: pzcV32, fresh: r36PrizeFresh, fullCover: 3,
		actions: []string{"Fund", "Enter1", "Enter2", "Reveal1", "Reveal2", "Draw", "Wd1", "Wd2", "Refund"},
		mutants: []r36Mut{
			{"gm-r36-exh-prize-fee-not-burned", "265 STORE(\"burned\", LOAD(\"burned\") + LOAD(\"fee\"))\n", "265 STORE(\"burned\", LOAD(\"burned\"))\n", "Enter keeps the fee off the burned counter"},
			{"gm-r36-exh-prize-forfeit-not-burned", "150 STORE(\"burned\", LOAD(\"burned\") + forf)\n", "150 STORE(\"burned\", LOAD(\"burned\"))\n", "Draw drops the no-reveal bonds from the books"},
			{"gm-r36-exh-prize-refund-not-debited", "100 STORE(\"rf\" + ITOA(r), LOAD(\"rf\" + ITOA(r)) - a)\n", "100 STORE(\"rf\" + ITOA(r), LOAD(\"rf\" + ITOA(r)))\n", "RefundFund pays without debiting the refundable pot"},
		}})
}

// ---------------------------------------------------------------- gt_service v3.1

type r36Svc struct {
	r36Base
	n    int
	last map[string]uint64 // actor -> epoch of its last committed Commit / Sponsor
	e0   uint64
	has0 bool
}

func r36SvcFresh(t *testing.T, src string) r36Inst {
	w := gtNew(t, "owner", "A", "B", "sp", "x")
	w.at(1000) // epoch 100: e = 10
	sc := r36Install(t, w, src, "owner")
	w.must(sc, "Freeze", "owner", 0, nil) // fee 1000, rho 50, boost 100, minw 10000, no MAT
	return &r36Svc{r36Base: r36Base{w: w, sc: sc, ok: map[string]int{}}, last: map[string]uint64{}}
}

func (s *r36Svc) ep() uint64 { return s.w.s.height / s.u("epoch") }

func (s *r36Svc) do(act string) error {
	w, sc := s.w, s.sc
	E := s.u("epoch")
	switch act {
	case "CommitA", "CommitB": // 5 commits: A alone W 5,000 < minw; A and B W 10,000 >= minw
		who := act[6:]
		var err error
		for i := 0; i < 5; i++ {
			s.n++
			if err = w.call(sc, "Commit", who, s.u("fee"), nil, gtS("h", apSha(fmt.Sprintf("doc-%s-%d", who, s.n)))); err != nil {
				break
			}
		}
		if err == nil {
			s.last[who] = s.ep()
			if !s.has0 {
				s.e0, s.has0 = s.ep(), true
			}
		}
		return s.note(act, err)
	case "Sponsor":
		err := w.call(sc, "Sponsor", "sp", 5000, nil)
		if err == nil {
			s.last["sp"] = s.ep()
		}
		return s.note(act, err)
	case "Next":
		w.at(w.s.height + E)
		return s.note(act, nil)
	case "ClaimA", "ClaimB":
		who := act[5:]
		e, ok := s.last[who]
		if !ok {
			e = s.ep()
		}
		s.adv((e + 1) * E)
		return s.note(act, w.call(sc, "ClaimRebate", who, 0, nil, gtU("e", e)))
	case "Refund":
		e, ok := s.last["sp"]
		if !ok {
			e = s.ep()
		}
		s.adv((e + 1) * E)
		return s.note(act, w.call(sc, "RefundSponsor", "sp", 0, nil, gtU("e", e)))
	case "Sweep":
		e := s.e0
		if !s.has0 {
			e = s.ep()
		}
		d := 10 * E
		if d < 4800 {
			d = 4800
		}
		s.adv((e+1)*E + d)
		return s.note(act, w.call(sc, "Sweep", "x", 0, nil, gtU("e", e)))
	case "Withdraw":
		return s.note(act, w.call(sc, "WithdrawTreasury", "owner", 0, nil, gtU("amount", s.u("treasury"))))
	}
	return fmt.Errorf("unknown action %s", act)
}

func (s *r36Svc) check() error {
	if held, liab := s.held(), svcLiab31(s.w, s.sc, s.ep()+1); held != liab {
		return fmt.Errorf("gt_service v3.1 holds %d, liabilities %d", held, liab)
	}
	return nil
}

func TestR36ExhaustiveServiceV31(t *testing.T) {
	r36Run(t, r36Spec{name: "gt_service v3.1", file: svcV31, fresh: r36SvcFresh, fullCover: 3,
		actions: []string{"CommitA", "CommitB", "Sponsor", "Next", "ClaimA", "ClaimB", "Refund", "Sweep", "Withdraw"},
		mutants: []r36Mut{
			{"gm-r36-exh-svc-q-not-counted", "96 STORE(\"Q\" + ITOA(e), LOAD(\"Q\" + ITOA(e)) + pay)\n", "96 STORE(\"Q\" + ITOA(e), LOAD(\"Q\" + ITOA(e)))\n", "ClaimRebate pays without counting the paid total, the settle overpays treasury"},
			{"gm-r36-exh-svc-refund-p-kept", "130 STORE(\"P\" + ITOA(e), LOAD(\"P\" + ITOA(e)) - a)\n", "130 STORE(\"P\" + ITOA(e), LOAD(\"P\" + ITOA(e)))\n", "RefundSponsor pays the sponsor but leaves it in the epoch pool"},
			{"gm-r36-exh-svc-t-not-credited", "250 STORE(\"T\" + ITOA(e), LOAD(\"T\" + ITOA(e)) + f - r)\n", "250 STORE(\"T\" + ITOA(e), LOAD(\"T\" + ITOA(e)))\n", "Commit keeps the treasury share of the fee off the books"},
			{"gm-r36-exh-svc-withdraw-not-debited", "30 STORE(\"treasury\", LOAD(\"treasury\") - amount)\n", "30 STORE(\"treasury\", LOAD(\"treasury\"))\n", "WithdrawTreasury pays without debiting treasury"},
		}})
}

// ---------------------------------------------------------------- gt_audit v3.4 / v3.5

type r36Aud struct {
	r36Base
	works  uint64            // committed Work calls (model of np)
	credit map[string]uint64 // "w<e>_<tag>" -> model credits
}

func r36AudFresh(t *testing.T, src string) r36Inst {
	w := gtNew(t, "owner", "A", "B", "x")
	w.at(100)
	sc := r36Install(t, w, src, "owner")
	w.must(sc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", 8))
	w.must(sc, "Freeze", "owner", 0, nil)
	return &r36Aud{r36Base: r36Base{w: w, sc: sc, ok: map[string]int{}}, credit: map[string]uint64{}}
}

func (a *r36Aud) do(act string) error {
	w, sc := a.w, a.sc
	na := a.u("na")
	r := uint64(0)
	if na > 0 {
		r = na - 1
	}
	p := "a" + apU(r) + "_"
	start := a.u(p + "start")
	good := apAns("good")
	ans := map[string]string{"A": good, "B": apAns("junk")}
	switch act {
	case "Post":
		h := w.s.height
		return a.note(act, w.call(sc, "Post", "owner", 30000, nil, gtU("task", 1), gtU("from", h-50), gtU("upto", h-1),
			gtS("commit", apSponsorCommit(good, na, "pp"))))
	case "EnterA", "EnterB":
		who := act[5:]
		dep := apBond + a.u(p+"efee")
		return a.note(act, w.call(sc, "Enter", who, dep, nil, gtU("a", r), gtS("commit", apAuditorCommit(ans[who], r, "s-"+who, w.gtAuditAddr(who)))))
	case "RevS":
		a.adv(start + 21)
		return a.note(act, w.call(sc, "RevealSponsor", "owner", 0, nil, gtU("a", r), gtS("answer", good), gtS("salt", "pp")))
	case "RevA", "RevB":
		who := act[3:]
		a.adv(start + 41)
		return a.note(act, w.call(sc, "Reveal", who, 0, nil, gtU("a", r), gtU("j", a.u(p+"in"+w.raw(who))), gtS("answer", ans[who]), gtS("salt", "s-"+who)))
	case "Settle":
		a.adv(start + 61)
		return a.note(act, w.call(sc, "Settle", "x", 0, nil, gtU("a", r)))
	case "WdA", "WdB":
		who := act[2:]
		return a.note(act, w.call(sc, "Withdraw", who, 0, nil, gtU("a", r), gtU("j", a.u(p+"in"+w.raw(who)))))
	case "Reclaim":
		return a.note(act, w.call(sc, "Reclaim", "owner", 0, nil, gtU("a", r)))
	case "Work": // anchor a block of the current height crediting A 9 times, prove it one block later
		h := w.s.height
		tag := w.poolTag("A")
		blk := v34Block(w.t, p4Base(w.t), h, v34Rep(tag, 9), "0100000000000000", make([]byte, 32))
		if _, _, err := w.runAt(sc, blk.id, h, "Anchor", "x", 0); err != nil {
			return fmt.Errorf("anchor %d refused: %v", h, err)
		}
		w.at(h + 1)
		err := r35Work(w, sc, h+1, "Work", h, blk, blk.ntx)
		if err == nil {
			a.works++
			a.credit[fmt.Sprintf("w%d_%s", h/a.u("pwin"), tag)] += 9
		}
		return a.note(act, err)
	}
	return fmt.Errorf("unknown action %s", act)
}

func (a *r36Aud) check() error {
	if held, liab := a.held(), apAuditLiab(a.w, a.sc); held != liab {
		return fmt.Errorf("gt_audit holds %d, burned + rounds = %d", held, liab)
	}
	if np := a.u("np"); np != a.works {
		return fmt.Errorf("np %d, model %d proven blocks", np, a.works)
	}
	for k, v := range a.credit {
		if got := a.u(k); got != v {
			return fmt.Errorf("%s = %d, model %d", k, got, v)
		}
	}
	return nil
}

var r36AudActions = []string{"Post", "EnterA", "EnterB", "RevS", "RevA", "RevB", "Settle", "WdA", "WdB", "Reclaim", "Work"}

func r36AudMutants() []r36Mut {
	return []r36Mut{
		{"gm-r36-exh-aud-efee-not-burned", "205 STORE(\"burned\", LOAD(\"burned\") + LOAD(p + \"efee\"))\n", "205 STORE(\"burned\", LOAD(\"burned\"))\n", "Enter keeps the entry fee off the burned counter"},
		{"gm-r36-exh-aud-refund-zero", "305 STORE(p + \"sb\", LOAD(p + \"fund\"))\n", "305 STORE(p + \"sb\", 0)\n", "a no-reveal Settle strands the bounty"},
		{"gm-r36-exh-aud-reclaim-twice", "100 STORE(p + \"sbx\", 1)\n", "100 STORE(p + \"sbx\", 0)\n", "Reclaim pays without marking the refund taken"},
		{"gm-r36-exh-aud-np-frozen", "290 STORE(\"np\", LOAD(\"np\") + 1)\n", "290 STORE(\"np\", LOAD(\"np\"))\n", "a proof is not counted"},
		{"gm-r36-exh-aud-credit-double", "266 STORE(k, LOAD(k) + 1)\n", "266 STORE(k, LOAD(k) + 2)\n", "every miniblock credits twice"},
	}
}

func TestR36ExhaustiveAuditV34(t *testing.T) {
	r36Run(t, r36Spec{name: "gt_audit v3.4", file: v34File, fresh: r36AudFresh, fullCover: 5, actions: r36AudActions, mutants: r36AudMutants()})
}

func TestR36ExhaustiveAuditV35(t *testing.T) {
	r36Run(t, r36Spec{name: "gt_audit v3.5", file: r35V35File, fresh: r36AudFresh, fullCover: 5, actions: r36AudActions, mutants: r36AudMutants()})
}

// ---------------------------------------------------------------- gt_pool v4

type r36Pool struct {
	r36Base
	e0    uint64
	ecred map[string]uint64 // member -> epoch of its last credited proof
}

func r36PoolFresh(t *testing.T, src string) r36Inst {
	w := gtNew(t, "owner", "A", "B", "sp")
	w.at(r33E1*r33Len + 10)
	sc := r36Install(t, w, src, "owner", gtU("S", 100000))
	return &r36Pool{r36Base: r36Base{w: w, sc: sc, ok: map[string]int{}}, e0: r33E1, ecred: map[string]uint64{}}
}

func (p *r36Pool) do(act string) error {
	w, sc := p.w, p.sc
	L, G := p.u("epochlen"), p.u("grace")
	tagA := w.poolTag("A")
	eA, hasA := p.ecred["A"]
	if !hasA {
		eA = w.s.height / L
	}
	switch act {
	case "RegA", "RegB":
		return p.note(act, w.call(sc, "Register", act[3:], p.u("fee"), nil))
	case "Fund":
		return p.note(act, w.call(sc, "Fund", "sp", 40000, nil, gtU("e", w.s.height/L)))
	case "LockA":
		return p.note(act, w.call(sc, "Lock", "A", 30000, nil, gtU("T", 2000)))
	case "UnlockA":
		p.adv(p.u("ul_" + tagA))
		return p.note(act, w.call(sc, "Unlock", "A", 0, nil))
	case "ProveA": // a block of the current height whose 9 non-final miniblocks are A's, proven by A one block later
		h := w.s.height
		blk := p4Synth10(w.t, h, v34Rep(tagA, 9), int(h%1000)*10, make([]byte, 32), 0)
		if _, _, err := w.runAt(sc, blk.id, h, "Anchor", "x", 0); err != nil {
			return fmt.Errorf("anchor %d refused: %v", h, err)
		}
		w.at(h + 1)
		_, _, err := w.runAt(sc, p4Later(h, 0x36), h+1, "ProveBlock", "A", 20000, gtU("h", h), gtS("hx", blk.hx), gtU("ntx", 0))
		if err == nil && p.w.vExists(sc, fmt.Sprintf("W%d_%s", h/L, tagA)) {
			p.ecred["A"] = h / L
		}
		return p.note(act, err)
	case "ClaimA":
		p.adv((eA+1)*L + G)
		return p.note(act, w.call(sc, "Claim", "A", 0, nil, gtU("e", eA)))
	case "Rollover":
		p.adv((p.e0+5)*L + G)
		return p.note(act, w.call(sc, "Rollover", "x", 0, nil, gtU("e", p.e0)))
	case "MW":
		return p.note(act, w.call(sc, "MakeWhole", "sp", 2000, nil, gtU("e", eA), gtS("x", tagA)))
	case "ClaimMW":
		return p.note(act, w.call(sc, "ClaimMW", "A", 0, nil, gtU("e", eA)))
	}
	return fmt.Errorf("unknown action %s", act)
}

func (p *r36Pool) check() error {
	held := p.held()
	stk, inM, outM := p.u("stk"), p.u("inM"), p.u("outM")
	in := p.u("inF") + p.u("inS") + inM + stk
	out := p.u("outP") + p.u("outC") + outM
	if in < out || held != in-out {
		return fmt.Errorf("gt_pool v4 holds %d, inF + inS + inM + stk - outP - outC - outM = %d - %d", held, in, out)
	}
	pools := p.u("burned")
	for e := p.e0 - 2; e <= p.e0+48; e++ {
		pools += p.u(fmt.Sprintf("P%d", e))
	}
	if held != pools+stk+inM-outM {
		return fmt.Errorf("gt_pool v4 holds %d, burned + epoch pools + stk + escrow = %d", held, pools+stk+inM-outM)
	}
	var s uint64
	for _, n := range []string{"A", "B"} {
		s += p.u("s_" + p.w.poolTag(n))
	}
	if s != stk {
		return fmt.Errorf("sum s_ %d, stk %d", s, stk)
	}
	return nil
}

func TestR36ExhaustivePoolV4(t *testing.T) {
	r36Run(t, r36Spec{name: "gt_pool v4", file: "r34/gt_pool_v4.bas", fresh: r36PoolFresh, fullCover: 4,
		actions: []string{"RegA", "RegB", "Fund", "LockA", "UnlockA", "ProveA", "ClaimA", "Rollover", "MW", "ClaimMW"},
		mutants: []r36Mut{
			{"gm-r36-exh-pool-burn-unbooked", "30 STORE(\"burned\", LOAD(\"burned\") + burn)\n", "30 STORE(\"burned\", LOAD(\"burned\"))\n", "inflow keeps the burned share off the books"},
			{"gm-r36-exh-pool-unlock-stk-kept", "105 STORE(\"stk\", LOAD(\"stk\") - s)\n", "105 STORE(\"stk\", LOAD(\"stk\"))\n", "Unlock pays the stake but keeps it in stk"},
			{"gm-r36-exh-pool-claim-p-kept", "190 STORE(\"P\" + ITOA(e), pget(e) - amt)\n", "190 STORE(\"P\" + ITOA(e), pget(e))\n", "Claim pays without debiting the epoch pool"},
			{"gm-r36-exh-pool-prover-p-kept", "320 STORE(\"P\" + ITOA(e), pget(e) - pay)\n", "320 STORE(\"P\" + ITOA(e), pget(e))\n", "the prover fee is paid without debiting the epoch pool"},
		}})
}

// ---------------------------------------------------------------- gt_beacon v3 (model-based)

type r36Beacon struct {
	r36Base
	owner, pend string
	nent, nsub  uint64
	sub         bool
	nk          map[string]int64 // key -> n_ (history count); -1 absent
	v           int
}

func r36BeaconFresh(t *testing.T, src string) r36Inst {
	w := gtNew(t, "owner", "y", "s1")
	w.at(1000)
	sc := r36Install(t, w, src, "owner")
	return &r36Beacon{r36Base: r36Base{w: w, sc: sc, ok: map[string]int{}}, owner: "owner", nk: map[string]int64{}}
}

func (b *r36Beacon) expect(act string, want bool, err error) error {
	if (err == nil) != want {
		return fmt.Errorf("%s: committed %v, the model expects %v (%v)", act, err == nil, want, err)
	}
	return b.note(act, err)
}

func (b *r36Beacon) do(act string) error {
	w, sc := b.w, b.sc
	switch act {
	case "PubK1", "PubK2", "PubY":
		k, signer := "k1", "owner"
		if act == "PubK2" {
			k = "k2"
		}
		if act == "PubY" {
			signer = "y"
		}
		b.v++
		err := w.call(sc, "Publish", signer, 0, nil, gtS("k", k), gtS("v", fmt.Sprintf("value %d", b.v)), gtU("from", 900), gtU("upto", w.s.height))
		want := b.owner == signer // values differ and upto never decreases, so the owner's Publish always commits
		if want && err == nil {
			if _, ok := b.nk[k]; !ok {
				b.nk[k] = 0
				b.nent++
			} else {
				b.nk[k]++
			}
		}
		return b.expect(act, want, err)
	case "Sub":
		err := w.call(sc, "Subscribe", "s1", 0, nil)
		want := !b.sub
		if want && err == nil {
			b.sub, b.nsub = true, b.nsub+1
		}
		return b.expect(act, want, err)
	case "Unsub":
		err := w.call(sc, "Unsubscribe", "s1", 0, nil)
		want := b.sub
		if want && err == nil {
			b.sub, b.nsub = false, b.nsub-1
		}
		return b.expect(act, want, err)
	case "Transfer":
		err := w.call(sc, "Transfer", "owner", 0, nil, gtS("a", w.addr["y"].String()))
		want := b.owner == "owner"
		if want && err == nil {
			b.pend = "y"
		}
		return b.expect(act, want, err)
	case "Cancel":
		err := w.call(sc, "Cancel", "owner", 0, nil)
		want := b.owner == "owner" && b.pend != ""
		if want && err == nil {
			b.pend = ""
		}
		return b.expect(act, want, err)
	case "Accept":
		err := w.call(sc, "Accept", "y", 0, nil)
		want := b.pend == "y"
		if want && err == nil {
			b.owner, b.pend = "y", ""
		}
		return b.expect(act, want, err)
	case "Tick":
		w.at(w.s.height + 1)
		return b.note(act, nil)
	}
	return fmt.Errorf("unknown action %s", act)
}

func (b *r36Beacon) check() error {
	w, sc := b.w, b.sc
	if o, _ := w.read(sc, "owner").(string); o != w.raw(b.owner) {
		return fmt.Errorf("owner is not the model's %s", b.owner)
	}
	if pe := w.vExists(sc, "pend"); pe != (b.pend != "") {
		return fmt.Errorf("pend exists %v, model %q", pe, b.pend)
	}
	if b.u("nent") != b.nent || b.u("nsub") != b.nsub {
		return fmt.Errorf("nent %d nsub %d, model %d %d", b.u("nent"), b.u("nsub"), b.nent, b.nsub)
	}
	for _, k := range []string{"k1", "k2"} {
		n, ok := b.nk[k]
		got, ex := w.vOptU(sc, "n_"+k)
		if ex != ok || (ok && int64(got) != n) {
			return fmt.Errorf("n_%s = %d (exists %v), model %d (exists %v)", k, got, ex, n, ok)
		}
	}
	if h := b.held(); h != 0 {
		return fmt.Errorf("gt_beacon v3 holds %d DERO", h)
	}
	return nil
}

func TestR36ExhaustiveBeaconV3(t *testing.T) {
	r36Run(t, r36Spec{name: "gt_beacon v3", file: bc3File, fresh: r36BeaconFresh, fullCover: 2,
		actions: []string{"PubK1", "PubK2", "PubY", "Sub", "Unsub", "Transfer", "Cancel", "Accept", "Tick"},
		mutants: []r36Mut{
			{"gm-r36-exh-beacon-unsub-count", "60 STORE(\"nsub\", LOAD(\"nsub\") - 1)\n", "60 STORE(\"nsub\", LOAD(\"nsub\"))\n", "Unsubscribe keeps the subscriber count"},
			{"gm-r36-exh-beacon-accept-pend-kept", "50 DELETE(\"pend\")\n", "", "Accept leaves the pending transfer standing"},
			{"gm-r36-exh-beacon-publish-anyone", "20 IF LOAD(\"owner\") != SIGNER() THEN GOTO 900\n30 IF STRLEN(k) == 0", "30 IF STRLEN(k) == 0", "anyone can publish"},
			{"gm-r36-exh-beacon-nent-frozen", "90 STORE(\"nent\", LOAD(\"nent\") + 1)\n", "90 STORE(\"nent\", LOAD(\"nent\"))\n", "a new key is not counted"},
		}})
}

// ---------------------------------------------------------------- gt_attest v4: depth 6 and the treasury mutant

// TestR36AttestV4ExhaustiveDeep: R35's bounded-exhaustive exploration (r35ExhActions, r35ExhDo, the identity after
// every call and the drain at every leaf) sharded by the first action so a depth-6 run (597,870 sequences) uses
// every core. Default (R36_EXH_DEPTH unset): only the two sequences that reach the deep states run, 3 rejected (depth
// 6) and 4 undecided (depth 5). At R36_EXH_DEPTH >= 6 every claim state 0..4 must be reached.
func TestR36AttestV4ExhaustiveDeep(t *testing.T) {
	d, _ := strconv.Atoi(os.Getenv("R36_EXH_DEPTH"))
	run := func(t *testing.T, seq []string) uint64 {
		a := r35AtNew(t)
		base := uint64(1000)
		a.w.at(base)
		for k, act := range seq {
			r35ExhDo(a, act, base)
			r35AtIdentity(a.w, a.sc, fmt.Sprintf("%v step %d", seq, k))
		}
		s := uint64(99)
		if a.w.readU(a.sc, "nc") > 0 {
			s = a.w.readU(a.sc, "c0s")
		}
		r35AtDrain(a.w, a.sc, fmt.Sprintf("%v", seq))
		return s
	}
	if d < 1 {
		rej := run(t, []string{"Stake", "Claim", "Challenge", "Commit", "Reveal", "Finalize"})
		und := run(t, []string{"Stake", "Claim", "Challenge", "Commit", "Finalize"})
		if rej != 3 || und != 4 {
			t.Fatalf("deep states: commit+reveal(0)+finalize gives state %d (want 3 rejected), commit+finalize gives %d (want 4 undecided)", rej, und)
		}
		t.Logf("gt_attest v4: the depth-6 sequence reaches state 3 (rejected) and the depth-5 one state 4 (undecided); R36_EXH_DEPTH=6 runs all 597,870 sequences")
		return
	}
	var mu sync.Mutex
	seen := map[uint64]int{}
	total := 0
	t.Run("shards", func(t *testing.T) {
		for _, first := range r35ExhActions {
			first := first
			t.Run(first, func(t *testing.T) {
				t.Parallel()
				n := 0
				loc := map[uint64]int{}
				var gen func(pre []string)
				gen = func(pre []string) {
					n++
					loc[run(t, pre)]++
					if len(pre) == d {
						return
					}
					for _, x := range r35ExhActions {
						gen(append(append([]string{}, pre...), x))
					}
				}
				gen([]string{first})
				mu.Lock()
				total += n
				for k, v := range loc {
					seen[k] += v
				}
				mu.Unlock()
			})
		}
	})
	keys := []int{}
	for k := range seen {
		keys = append(keys, int(k))
	}
	sort.Ints(keys)
	t.Logf("bounded-exhaustive gt_attest v4: %d sequences (depth <= %d over %d actions, 9 parallel shards), identity after every call, drain at every leaf; final claim states %v (99 = no claim)",
		total, d, len(r35ExhActions), seen)
	want := []uint64{0, 1, 2}
	if d >= 5 {
		want = append(want, 4)
	}
	if d >= 6 {
		want = append(want, 3)
	}
	for _, s := range want {
		if seen[s] == 0 {
			t.Fatalf("claim state %d never reached at depth %d (%v)", s, d, seen)
		}
	}
}

// r36AtCheck is r35AtIdentity without failing the test (the mutant runs need the verdict).
func r36AtCheck(w *gtWorld, sc crypto.Hash) error {
	liab, minted := r35AtLiability(w, sc)
	if held := int64(w.held(sc, crypto.ZEROHASH)); held != liab {
		return fmt.Errorf("gt_attest v4 holds %d, treasury + burned + owed + stakes + claim liabilities = %d", held, liab)
	}
	if got, _ := w.vOptU(sc, "minted"); got != minted {
		return fmt.Errorf("minted %d, sum k x reward %d", got, minted)
	}
	return nil
}

// r36TreasuryScenario: j1 (300,000) and j2 (200,000) stake; miner claims k 2; chal challenges; j1 votes 0 (reject), j2
// votes 1; both reveal; Finalize rejects (no 300,000 > yes 200,000), pot = j2's 200,000 x slash 10 % = 20,000; j1
// (winner) is paid the pot, j2 (loser) is cut 20,000. After the last juror settles: treasury == cuts - paid. The
// identity is checked after every call.
func r36TreasuryScenario(t *testing.T, src string) error {
	w := gtNew(t, "owner", "miner", "chal", "j1", "j2", "j3", "other") // r35AtLiability reads j1..j3
	w.at(100)
	scid, _, _, err := gtInstallCapped(w.s, src, w.addr["owner"])
	if err != nil {
		t.Fatalf("install v4: %v", err)
	}
	sc := scid
	w.must(sc, "SetMinFrom", "owner", 0, nil, gtU("h", 1))
	w.must(sc, "Freeze", "owner", 0, nil)
	steps := []struct {
		name string
		f    func() error
	}{
		{"Stake j1", func() error { return w.call(sc, "Stake", "j1", 300000, nil) }},
		{"Stake j2", func() error { return w.call(sc, "Stake", "j2", 200000, nil) }},
		{"Claim", func() error {
			w.at(1000)
			return w.call(sc, "Claim", "miner", 2*w.readU(sc, "bond"), nil, gtU("from", 980), gtU("upto", 989), gtU("k", 2))
		}},
		{"Challenge", func() error { return w.call(sc, "Challenge", "chal", w.readU(sc, "c0cb"), nil, gtU("i", 0)) }},
		{"Commit j1", func() error {
			return w.call(sc, "CommitVote", "j1", 0, nil, gtU("i", 0), gtS("h", at4CommitVote(sc, 0, 0, "s1", w.gtAuditAddr("j1"))))
		}},
		{"Commit j2", func() error {
			return w.call(sc, "CommitVote", "j2", 0, nil, gtU("i", 0), gtS("h", at4CommitVote(sc, 0, 1, "s2", w.gtAuditAddr("j2"))))
		}},
		{"Reveal j1", func() error {
			w.at(1000 + w.readU(sc, "window") + w.readU(sc, "commitw") + 1)
			return w.call(sc, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "s1"))
		}},
		{"Reveal j2", func() error {
			return w.call(sc, "RevealVote", "j2", 0, nil, gtU("i", 0), gtU("vote", 1), gtS("salt", "s2"))
		}},
		{"Finalize", func() error {
			w.at(1000 + w.readU(sc, "window") + w.readU(sc, "commitw") + w.readU(sc, "revealw") + 1)
			return w.call(sc, "Finalize", "other", 0, nil, gtU("i", 0))
		}},
		{"ClaimJuror j1", func() error { return w.call(sc, "ClaimJuror", "j1", 0, nil, gtU("i", 0)) }},
		{"ClaimJuror j2", func() error { return w.call(sc, "ClaimJuror", "j2", 0, nil, gtU("i", 0)) }},
	}
	for _, s := range steps {
		if err := s.f(); err != nil {
			t.Fatalf("treasury scenario: %s refused: %v", s.name, err)
		}
		if err := r36AtCheck(w, sc); err != nil {
			return fmt.Errorf("after %s: %v", s.name, err)
		}
	}
	if s := w.readU(sc, "c0s"); s != 3 {
		t.Fatalf("treasury scenario: claim state %d, want 3 (rejected)", s)
	}
	paid, cuts := w.readU(sc, "c0paid"), w.readU(sc, "c0cuts")
	if paid == 0 || cuts == 0 {
		t.Fatalf("treasury scenario: paid %d cuts %d: both must be > 0 for the test to bind", paid, cuts)
	}
	if tr := w.readU(sc, "treasury"); tr != cuts-paid {
		return fmt.Errorf("treasury %d, cuts %d - paid %d = %d", tr, cuts, paid, cuts-paid)
	}
	return nil
}

func TestR36AttestV4TreasuryNetOfPaid(t *testing.T) {
	src := gtCodeV3(t, at4File)
	if err := r36TreasuryScenario(t, src); err != nil {
		t.Fatalf("gt_attest v4: %v", err)
	}
	from := "420 STORE(\"treasury\", LOAD(\"treasury\") + LOAD(p + \"cuts\") - LOAD(p + \"paid\"))\n"
	to := "420 STORE(\"treasury\", LOAD(\"treasury\") + LOAD(p + \"cuts\"))\n"
	if strings.Count(src, from) != 1 {
		t.Fatalf("mutant anchor occurs %d times", strings.Count(src, from))
	}
	err := r36TreasuryScenario(t, strings.Replace(src, from, to, 1))
	if err == nil {
		t.Fatalf("gm-r35-at4-treasury-ignores-paid NOT caught by the deterministic scenario")
	}
	t.Logf("gt_attest v4: treasury == cuts - paid with a paid winner and a cut loser; planted defects caught 1/1 (gm-r35-at4-treasury-ignores-paid: %v)", err)
}
