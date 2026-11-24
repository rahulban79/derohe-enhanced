package dvm

// R34 W34-2: the gt_pool v3 invariant suite (gametheory/contracts/gt_pool.bas; D-21 non-consensus: tests only).
// An independent model of every v3 rule runs next to the contract over a synthesized main chain (real mainnet block
// layout, every height one block, tips linked, 1- and 2-byte tx counts), and after EVERY call checks:
//   conservation  SC balance == burned + sum P<e> + sum s_<tag>
//   provenance    inF + inS == burned + sum P<e> + outP + outC, and per epoch P<e> == Ff + Fs + Fr - Fp - claims - Fo,
//                 each provenance key equal to the model's
//   smoothing     every inflow is spread over M = 8 epochs in equal parts (remainder first), never to a past epoch
//   cap           every claim == min(P0 * W / TW, cap % of P0); never more than the snapshot holds
//   burn locked   burned only grows and is never sent; the SC never holds less than it
//   credits       equal to the Go block decoder's count of non-final miniblocks with a member tag (proof time or Late)
// plus a split-neutrality test on the contract and the joint gas budget of every v3 entrypoint at its worst case
// (critic CRIT-08).

import (
	"fmt"
	mrand "math/rand"
	"sort"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

type p3Run struct {
	*plRun
	F        map[string]uint64 // provenance per epoch: "Ff<e>", "Fs<e>", "Fr<e>", "Fp<e>", "Fo<e>"
	inF, inS uint64
	outP     uint64
	outC     uint64
	unk      map[uint64][]string // non-member tags of each proven block (u<h>)
	late     map[string]bool     // h_tag
	lastBurn uint64
	chunks   int
	// R34 GT-B47 (gt_pool v4 revision): v4 switches the model to the v4 Rollover window (RA1-03) and the Late
	// registration bound (PA-03); rh = registration height by tag; esc = the make-whole escrow held (GT-B86)
	v4  bool
	rh  map[string]uint64
	esc uint64
}

func p3Start(t *testing.T, seed int64, names ...string) *p3Run {
	all := append([]string{"owner", "prover", "sponsor"}, names...)
	w := gtNew(t, all...)
	w.at(plBase)
	sc := w.installV3("gt_pool.bas", "owner")
	r := &plRun{t: t, w: w, sc: sc, l: vNewLedger(t, w, sc), H: plBase, names: all,
		ch:  &plChain{t: t, base: r33LoadBlocks(t), b: map[uint64]*plBlock{}, top: plBase - 1},
		mem: map[string]*plMember{}, byName: map[string]*plMember{}, P: map[uint64]uint64{}, P0: map[uint64]uint64{},
		W: map[string]uint64{}, wc: map[string]uint64{}, TW: map[uint64]uint64{}, claimed: map[string]bool{},
		anch: map[uint64]bool{}, pr: map[uint64]bool{}, kcount: map[string]uint64{}, kn: map[uint64]uint64{}, km: map[uint64]uint64{},
		rng: mrand.New(mrand.NewSource(seed))}
	return &p3Run{plRun: r, F: map[string]uint64{}, unk: map[uint64][]string{}, late: map[string]bool{}, rh: map[string]uint64{}}
}

func (r *p3Run) epochs() (lo, hi uint64) { return plBase/plLen - 1, r.H/plLen + p3K + 2*p3M + 8 }

func (r *p3Run) check() {
	r.t.Helper()
	w, sc := r.w, r.sc
	burned := w.readU(sc, "burned")
	if burned != r.burned {
		r.t.Fatalf("burned %d, model %d", burned, r.burned)
	}
	if burned < r.lastBurn {
		r.t.Fatalf("INVARIANT FAILS (burn locked): burned decreased %d -> %d", r.lastBurn, burned)
	}
	r.lastBurn = burned
	L := burned
	lo, hi := r.epochs()
	for e := lo; e <= hi; e++ {
		v, ok := w.vOptU(sc, fmt.Sprintf("P%d", e))
		if v != r.P[e] || (!ok && r.P[e] != 0) {
			r.t.Fatalf("P%d = %d, model %d", e, v, r.P[e])
		}
		L += v
		for _, k := range []string{"Ff", "Fs", "Fr", "Fp", "Fo"} {
			key := fmt.Sprintf("%s%d", k, e)
			if got, _ := w.vOptU(sc, key); got != r.F[key] {
				r.t.Fatalf("%s = %d, model %d", key, got, r.F[key])
			}
		}
	}
	var stakes uint64
	tags := []string{}
	for tag := range r.mem {
		stakes += w.readU(sc, "s_"+tag)
		tags = append(tags, tag)
	}
	if got, _ := w.vOptU(sc, "inM"); r.v4 && got-r.w.readU(sc, "outM") != r.esc {
		r.t.Fatalf("escrow inM - outM = %d, model %d", got-r.w.readU(sc, "outM"), r.esc)
	}
	r.l.conserve(L+stakes+r.esc, "burned + epoch pools + stakes + make-whole escrow")
	for k, want := range map[string]uint64{"inF": r.inF, "inS": r.inS, "outP": r.outP, "outC": r.outC} {
		if got := w.readU(sc, k); got != want {
			r.t.Fatalf("%s = %d, model %d", k, got, want)
		}
	}
	p3Identities(r.t, w, sc, lo, hi, tags)
}

// spread mirrors gt_pool v3 spread(): ok false when a pot would pass 10^13
func (r *p3Run) spreadOK(s, net uint64) bool {
	part := net / p3M
	for i := uint64(0); i < p3M; i++ {
		a := part
		if i == 0 {
			a += net % p3M
		}
		if a > 0 && r.P[s+i]+a > plPmax {
			return false
		}
	}
	return true
}

func (r *p3Run) spread(s, net uint64, src string) {
	part := net / p3M
	for i := uint64(0); i < p3M; i++ {
		a := part
		if i == 0 {
			a += net % p3M
		}
		if a == 0 {
			continue
		}
		// v4 RA1-03: a Rollover inside its fixed window may add to epoch e + 6 after it started, never to an epoch
		// whose claims have opened
		if s+i < r.H/plLen && !(r.v4 && src == "Fr" && r.H < (s+i+1)*plLen+plGrace) {
			r.t.Fatalf("INVARIANT FAILS (smoothing): inflow into past epoch %d", s+i)
		}
		r.P[s+i] += a
		r.F[fmt.Sprintf("%s%d", src, s+i)] += a
	}
}

func (r *p3Run) register(u string, dep uint64) {
	tag := r.w.poolTag(u)
	ok := dep == plFee && r.mem[tag] == nil && r.spreadOK(r.H/plLen, dep-dep*plBeta/100)
	r.l.do(ok, "Register", u, dep, nil, nil)
	if ok {
		m := &plMember{name: u, tag: tag}
		r.mem[tag], r.byName[u] = m, m
		r.rh[tag] = r.H
		b := dep * plBeta / 100
		r.burned += b
		r.inF += dep
		r.spread(r.H/plLen, dep-b, "Ff")
		r.l.loss[u] += dep
	}
	r.check()
}

func (r *p3Run) fund(s string, e, dep uint64) {
	cur := r.H / plLen
	b := dep * plBeta / 100
	ok := dep > 0 && e >= cur && e <= cur+p3K && r.spreadOK(e, dep-b)
	r.l.do(ok, "Fund", s, dep, nil, nil, gtU("e", e))
	if ok {
		r.burned += b
		r.inS += dep
		r.spread(e, dep-b, "Fs")
		r.l.loss[s] += dep
	}
	r.check()
}

func (r *p3Run) lock(u string, dep uint64) {
	m := r.byName[u]
	ok := dep > 0 && m != nil && m.s+dep <= plPmax
	r.l.do(ok, "Lock", u, dep, nil, nil)
	if ok {
		m.s += dep
		m.since = r.H
	}
	r.check()
}

func (r *p3Run) unlock(u string) {
	m := r.byName[u]
	ok := m != nil && m.s > 0 && r.H >= m.since+plLockh
	var pay map[string]uint64
	if ok {
		pay = map[string]uint64{u: m.s}
		m.s = 0
	}
	r.l.do(ok, "Unlock", u, 0, nil, pay)
	r.check()
}

// gen extends the main chain to height h; one block in 6 carries 120..170 txs (a 2-byte count above 127)
func (r *p3Run) gen(h uint64, tagPool []string) {
	c := r.ch
	for x := c.top + 1; x <= h; x++ {
		tip := make([]byte, 32)
		if pb := c.b[x-1]; pb != nil {
			copy(tip, pb.id[:])
		} else {
			r.rng.Read(tip)
		}
		tags := make([]string, 10)
		kh := make([]int, 10)
		final := make([]bool, 10)
		for i := range tags {
			tags[i] = tagPool[r.rng.Intn(len(tagPool))]
			kh[i] = r.rng.Intn(6)
		}
		switch r.rng.Intn(10) {
		case 0:
			final[r.rng.Intn(10)] = true
		case 1:
			final[9], final[r.rng.Intn(9)] = true, true
		default:
			final[9] = true
		}
		ntx := r.rng.Intn(4)
		if r.rng.Intn(6) == 0 {
			ntx = 120 + r.rng.Intn(51)
		}
		c.b[x] = p3Synth(r.t, c.base[0], x, tags, kh, final, tip, ntx)
	}
	if h > c.top {
		c.top = h
	}
}

func (r *p3Run) anchor(caller string) {
	b := r.ch.b[r.H]
	r.doAt(true, b.id, "Anchor", caller, nil)
	r.anch[r.H] = true
	r.check()
}

// credit mirrors credit(): returns the weight
func (r *p3Run) credit(m *plMember, h uint64) {
	e := h / plLen
	wt := uint64(100)
	if m.s > 0 && m.since+plLen <= h {
		wt += vMin(100*m.s/plS, 100)
	}
	k := plKey(e, m.tag)
	r.W[k] += wt
	r.wc[k]++
	r.TW[e] += wt
	r.credits++
}

// prove: ProveBlock / ProveParent (hex), or their chunk forms when the block has at most 3 txs and chunk is set
func (r *p3Run) prove(prover string, h uint64, parent, wrongNtx, chunk bool) {
	b := r.ch.b[h]
	e := h / plLen
	chunk = chunk && len(b.raw) <= 704
	ok := !r.pr[h] && r.H < (e+1)*plLen+plGrace && !wrongNtx
	if parent {
		ok = ok && r.pr[h+1]
	} else {
		ok = ok && h < r.H && r.anch[h]
	}
	ntx := b.ntx
	if wrongNtx {
		ntx++
	}
	pay := map[string]uint64{}
	if ok {
		flags, khs := plDecode(r.t, b.raw)
		n := 0
		for i, f := range flags {
			r.kcount[plKey(e, khs[i])]++
			r.kn[e]++
			if c := r.kcount[plKey(e, khs[i])]; c > r.km[e] {
				r.km[e] = c
			}
			if m := r.mem[f]; m != nil {
				r.credit(m, h)
				n++
			} else {
				r.unk[h] = append(r.unk[h], f)
			}
		}
		pf := fmt.Sprintf("Fp%d", e)
		in := r.F[fmt.Sprintf("Ff%d", e)] + r.F[fmt.Sprintf("Fs%d", e)] + r.F[fmt.Sprintf("Fr%d", e)]
		if n > 0 && r.byName[prover] != nil && r.P[e] >= plPfee && r.F[pf]+plPfee <= in*p3Pcap/100 {
			r.P[e] -= plPfee
			r.F[pf] += plPfee
			r.outP += plPfee
			pay[prover] = plPfee
			r.l.award[prover] += plPfee
		}
		r.pr[h] = true
	}
	var blid crypto.Hash
	blid[0], blid[1], blid[2] = 0x77, byte(r.H), byte(r.H>>8)
	entry := "ProveBlock"
	if parent {
		entry = "ProveParent"
	}
	if chunk {
		r.chunks++
		r.doAt(ok, blid, entry+"C", prover, pay, p3ChunkArgs(h, ntx, b.raw)...)
	} else {
		r.doAt(ok, blid, entry, prover, pay, gtU("h", h), gtS("hx", b.hx), gtU("ntx", ntx))
	}
	if ok {
		for _, m := range r.mem {
			k := plKey(e, m.tag)
			if got, _ := r.w.vOptU(r.sc, "w"+k); got != r.wc[k] {
				r.t.Fatalf("credit w%s = %d, Go decoder count %d", k, got, r.wc[k])
			}
			if got, _ := r.w.vOptU(r.sc, "W"+k); got != r.W[k] {
				r.t.Fatalf("W%s = %d, model %d", k, got, r.W[k])
			}
		}
		if got, _ := r.w.vOptU(r.sc, fmt.Sprintf("TW%d", e)); got != r.TW[e] {
			r.t.Fatalf("TW%d = %d, model %d", e, got, r.TW[e])
		}
		if r.kn[e] > 0 && (r.w.readU(r.sc, fmt.Sprintf("kn%d", e)) != r.kn[e] || r.w.readU(r.sc, fmt.Sprintf("km%d", e)) != r.km[e]) {
			r.t.Fatalf("census kn/km")
		}
		if got := r.w.read(r.sc, fmt.Sprintf("u%d", h)); (got != nil) != (len(r.unk[h]) > 0) {
			r.t.Fatalf("u%d presence %v, model %d tags", h, got != nil, len(r.unk[h]))
		}
	}
	r.check()
}

func (r *p3Run) lateCall(u string, h uint64) {
	m := r.byName[u]
	e := h / plLen
	n := 0
	if m != nil {
		for _, f := range r.unk[h] {
			if f == m.tag {
				n++
			}
		}
	}
	ok := m != nil && n > 0 && !r.late[fmt.Sprintf("%d_%s", h, m.tag)] && r.H < (e+1)*plLen+plGrace
	r.l.do(ok, "Late", u, 0, nil, nil, gtU("h", h))
	if ok {
		for i := 0; i < n; i++ {
			r.credit(m, h)
		}
		r.late[fmt.Sprintf("%d_%s", h, m.tag)] = true
		k := plKey(e, m.tag)
		if got := r.w.readU(r.sc, "W"+k); got != r.W[k] {
			r.t.Fatalf("late W%s = %d, model %d", k, got, r.W[k])
		}
	}
	r.check()
}

func (r *p3Run) claim(u string, e uint64) {
	m := r.byName[u]
	ok := r.H >= (e+1)*plLen+plGrace && r.H < (e+5)*plLen+plGrace && m != nil
	var pay map[string]uint64
	if ok {
		k := plKey(e, m.tag)
		_, has := r.W[k]
		ok = has && !r.claimed[k]
		if ok {
			if _, snap := r.P0[e]; !snap {
				r.P0[e] = r.P[e]
			}
			P0 := r.P0[e]
			amt := vMin(P0*r.W[k]/r.TW[e], P0*plCap/100)
			if amt > r.P[e] {
				r.t.Fatalf("INVARIANT FAILS (cap): claim %d > pot left %d", amt, r.P[e])
			}
			r.P[e] -= amt
			r.outC += amt
			r.claimed[k] = true
			if amt > 0 {
				pay = map[string]uint64{u: amt}
			}
			r.l.award[u] += amt
		}
	}
	r.l.do(ok, "Claim", u, 0, nil, pay, gtU("e", e))
	if ok {
		k := plKey(e, m.tag)
		if got := r.w.readU(r.sc, "c"+k); got > r.P0[e]*plCap/100 {
			r.t.Fatalf("INVARIANT FAILS (cap): c%s = %d > %d %% of %d", k, got, plCap, r.P0[e])
		}
	}
	r.check()
}

func (r *p3Run) rollover(who string, e uint64) {
	cur := r.H / plLen
	s := e + 6
	if r.H >= s*plLen && !r.v4 {
		s = cur + 1
	}
	if r.v4 && r.H >= (e+7)*plLen+plGrace { // v4 (RA1-03): e + 6 for every call before (e + 7) L + grace
		s = cur + 1
	}
	left := r.P[e]
	ok := r.H >= (e+5)*plLen+plGrace && left > 0 && r.spreadOK(s, left)
	r.l.do(ok, "Rollover", who, 0, nil, nil, gtU("e", e))
	if ok {
		r.P[e] = 0
		r.F[fmt.Sprintf("Fo%d", e)] += left
		r.spread(s, left, "Fr")
	}
	r.check()
}

// drain: claim every open claim, unlock every stake, roll every closed pot (repeatedly, as rolled funds land in later
// epochs); what stays is exactly burned + pots of epochs whose claims have not closed
func (r *p3Run) drain() {
	r.t.Helper()
	keys := []string{}
	for k := range r.W {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		var e uint64
		var tag string
		fmt.Sscanf(k, "%d_%s", &e, &tag)
		if r.H < (e+1)*plLen+plGrace {
			r.at((e+1)*plLen + plGrace)
		}
	}
	for _, k := range keys {
		var e uint64
		var tag string
		fmt.Sscanf(k, "%d_%s", &e, &tag)
		if !r.claimed[k] && r.H < (e+5)*plLen+plGrace {
			r.claim(r.mem[tag].name, e)
		}
	}
	r.at((r.H/plLen+6)*plLen + plLockh)
	tags := []string{}
	for tg := range r.mem {
		tags = append(tags, tg)
	}
	sort.Strings(tags)
	for _, tg := range tags {
		if r.mem[tg].s > 0 {
			r.unlock(r.mem[tg].name)
		}
	}
	for pass := 0; pass < 4; pass++ {
		es := []uint64{}
		for e, v := range r.P {
			if v > 0 && r.H >= (e+5)*plLen+plGrace {
				es = append(es, e)
			}
		}
		sort.Slice(es, func(i, j int) bool { return es[i] < es[j] })
		for _, e := range es {
			r.rollover("x", e)
		}
	}
	var open uint64
	for e, v := range r.P {
		if v > 0 && r.H >= (e+5)*plLen+plGrace {
			r.t.Errorf("INVARIANT FAILS (liveness): pot of closed epoch %d (%d) not rolled", e, v)
		}
		open += v
	}
	if got := r.w.held(r.sc, crypto.ZEROHASH); got != r.burned+open {
		r.t.Errorf("INVARIANT FAILS (liveness): SC holds %d, burned %d + open pots %d", got, r.burned, open)
	}
	r.l.balances(r.names...)
}

// randomized: members register (some after mining), lock and unlock, sponsors fund up to K epochs ahead, a main chain
// with 1- and 2-byte tx counts is mined and proven by Anchor + ProveBlock(C) + ProveParent(C) by members, non-members
// and anonymous callers, late credits, claims, rollovers; every invariant after every call
func TestR34PoolV3Random(t *testing.T) {
	for _, seed := range []int64{34, 3402, 340003} {
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			members := []string{"alice", "bob", "carol", "dave"}
			r := p3Start(t, seed, append(members, "eve", "x", "lena")...)
			rng := r.rng
			pick := func(s ...string) string { return s[rng.Intn(len(s))] }
			tagPool := []string{"0000000000000000", "0100000000000000", "deadbeefdeadbeef", r.w.poolTag("eve"), r.w.poolTag("lena")}
			for _, m := range members {
				tagPool = append(tagPool, r.w.poolTag(m), r.w.poolTag(m), r.w.poolTag(m)[:8]+"00000000")
			}
			r.gen(r.H, tagPool)
			lates := 0
			for step := 0; step < 900; step++ {
				r.at(r.H + uint64(rng.Intn(14)))
				r.gen(r.H, tagPool)
				cur := r.H / plLen
				switch a := rng.Intn(100); {
				case a < 5:
					dep := plFee
					if rng.Intn(6) == 0 {
						dep--
					}
					r.register(pick(append(members, "x")...), dep)
				case a < 10:
					e := cur + uint64(rng.Intn(10))
					if rng.Intn(8) == 0 && cur > 0 {
						e = cur - 1
					}
					r.fund(pick("sponsor", "x"), e, uint64(1+rng.Intn(300000)))
				case a < 14:
					r.lock(pick(append(members, "x")...), uint64(1+rng.Intn(150000)))
				case a < 17:
					r.unlock(pick(append(members, "x")...))
				case a < 31:
					r.anchor(pick("prover", "x"))
				case a < 50:
					hs := []uint64{}
					for h := range r.anch {
						if !r.pr[h] {
							hs = append(hs, h)
						}
					}
					sort.Slice(hs, func(i, j int) bool { return hs[i] < hs[j] })
					if len(hs) > 0 {
						h := hs[rng.Intn(len(hs))]
						if rng.Intn(25) == 0 {
							h = r.H
						}
						if r.ch.b[h] != nil {
							r.prove(pick("prover", "carol", "alice", "x"), h, false, rng.Intn(20) == 0, rng.Intn(2) == 0)
						}
					}
				case a < 68:
					hs := []uint64{}
					for h := range r.pr {
						if !r.pr[h-1] && r.ch.b[h-1] != nil {
							hs = append(hs, h-1)
						}
					}
					sort.Slice(hs, func(i, j int) bool { return hs[i] < hs[j] })
					if len(hs) > 0 {
						h := hs[rng.Intn(len(hs))]
						if rng.Intn(15) == 0 {
							h = r.H - uint64(rng.Intn(60))
						}
						if r.ch.b[h] != nil {
							r.prove(pick("prover", "carol", "bob"), h, true, rng.Intn(20) == 0, rng.Intn(2) == 0)
						}
					}
				case a < 74: // late credit for a block proven before a member registered (or a refused attempt)
					hs := []uint64{}
					for h := range r.unk {
						hs = append(hs, h)
					}
					sort.Slice(hs, func(i, j int) bool { return hs[i] < hs[j] })
					if len(hs) > 0 {
						r.lateCall(pick(append(members, "x")...), hs[rng.Intn(len(hs))])
						lates++
					}
				case a < 88:
					r.claim(pick(append(members, "x")...), cur-uint64(rng.Intn(7)))
				case a < 95:
					r.rollover(pick("x", "eve"), cur-5-uint64(rng.Intn(4)))
				default:
					switch rng.Intn(3) {
					case 0:
						r.l.do(false, "Initialize", pick("owner", "x"), 0, nil, nil)
					case 1:
						r.l.do(len(r.mem) == 0, "SetMcount", "owner", 0, nil, nil, gtU("n", 10)) // plBase < 1e6: refused once a member exists
					default:
						r.l.do(false, "Anchor", "x", 1, nil, nil)
					}
					r.check()
				}
				if step == 450 { // a miner that mined tagged from the start registers only now: Late recovers its proven work
					if r.H%plLen > plLen-12 {
						r.at(r.H + 12)
						r.gen(r.H, tagPool)
					}
					r.anchor("prover") // its recent blocks are proven before its Register (the PA-03 order)
					a := r.H
					r.at(a + 1)
					r.gen(r.H, tagPool)
					if !r.pr[a] {
						r.prove("prover", a, false, false, false)
					}
					for h := a - 1; h > a-8 && h/plLen == a/plLen && !r.pr[h]; h-- {
						r.prove("carol", h, true, false, rng.Intn(2) == 0)
					}
					r.register("lena", plFee)
					open := 0
					for h, u := range r.unk {
						for _, f := range u {
							if f == r.w.poolTag("lena") && r.H < (h/plLen+1)*plLen+plGrace {
								open++
							}
						}
					}
					t.Logf("step 450: lena registers; %d of her miniblocks in proven blocks inside their window", open)
					hs := []uint64{}
					for h := range r.unk {
						hs = append(hs, h)
					}
					sort.Slice(hs, func(i, j int) bool { return hs[i] < hs[j] })
					for _, h := range hs {
						if r.H < (h/plLen+1)*plLen+plGrace {
							r.lateCall("lena", h) // succeeds exactly when the model finds her tag in u<h>
							lates++
						}
					}
				}
				if step > 450 && rng.Intn(4) == 0 {
					all := []uint64{}
					for h := range r.unk {
						all = append(all, h)
					}
					sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
					hs := []uint64{}
					for _, h := range all {
						if rng.Intn(4) == 0 || r.H < (h/plLen+1)*plLen+plGrace { // mostly blocks still inside their window
							hs = append(hs, h)
						}
					}
					if len(hs) > 0 {
						r.lateCall("lena", hs[rng.Intn(len(hs))])
						lates++
					}
				}
			}
			late := 0
			for range r.late {
				late++
			}
			t.Logf("seed %d: %d calls, %d members, %d blocks proven (%d chunk calls), %d credits, %d late credits of %d attempts, burned %d, inF %d inS %d outP %d outC %d",
				seed, r.l.calls, len(r.mem), len(r.pr), r.chunks, r.credits, late, lates, r.burned, r.inF, r.inS, r.outP, r.outC)
			if r.credits == 0 || late == 0 || r.chunks == 0 {
				t.Fatalf("the sequence did not exercise credits / Late / chunks")
			}
			r.drain()
			vGas(t, r.w, "gt_pool.bas")
		})
	}
}

// split-neutrality on the contract: the same verified work and stake credited to one identity or split over two
// never pays the split more, at every stake level (below, at and above S) and pot size, while the identity stays
// under the per-identity cap. Above the cap, splitting goes around it: the documented limit of the cap (header; nogo-3
// ALT-N8-c), measured here as exactly the cap the second identity adds.
func TestR34PoolV3SplitNeutral(t *testing.T) {
	run := func(split bool, stake, pot uint64, opShare int) (uint64, bool) {
		names := []string{"a1", "a2", "o1", "o2", "o3", "o4", "o5", "o6", "o7", "o8"}
		r := p3Start(t, 1, names...)
		for _, n := range names {
			r.register(n, plFee)
		}
		if split {
			if stake/2+stake%2 > 0 {
				r.lock("a1", stake/2+stake%2)
			}
			if stake/2 > 0 {
				r.lock("a2", stake/2)
			}
		} else if stake > 0 {
			r.lock("a1", stake)
		}
		e := r.H/plLen + 2
		r.fund("sponsor", e, pot)
		start := e * plLen
		r.at(start + 5)
		t1, t2 := r.w.poolTag("a1"), r.w.poolTag("a2")
		for x := start; x <= start+5; x++ {
			tags := make([]string, 10)
			for i := 0; i < 9; i++ {
				if i < opShare && (x-start)%3 == 0 { // the operator mines in 2 of the 6 blocks
					tags[i] = t1
					if split && i%2 == 1 {
						tags[i] = t2
					}
				} else {
					tags[i] = r.w.poolTag(names[2+i%8]) // the other 8 members
				}
			}
			tags[9] = ""
			fin := make([]bool, 10)
			fin[9] = true
			tip := make([]byte, 32)
			if pb := r.ch.b[x-1]; pb != nil {
				copy(tip, pb.id[:])
			}
			r.ch.b[x] = p3Synth(t, r.ch.base[0], x, tags, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, fin, tip, 0)
		}
		r.ch.top = start + 5
		r.anchor("prover")
		r.at(start + 6)
		r.prove("prover", start+5, false, false, false)
		for h := start + 4; h >= start; h-- {
			r.prove("prover", h, true, false, false)
		}
		r.at((e+1)*plLen + plGrace)
		var pay uint64
		capped := false
		for _, n := range []string{"a1", "a2"} {
			k := plKey(e, r.w.poolTag(n))
			if _, ok := r.W[k]; ok {
				r.claim(n, e)
				pay += r.w.readU(r.sc, "c"+k)
				capped = capped || r.P0[e]*r.W[k]/r.TW[e] > r.P0[e]*plCap/100
			}
		}
		return pay, capped
	}
	under := 0
	for _, stake := range []uint64{0, 30001, 100000, 250000} {
		for _, pot := range []uint64{100000, 5000000} {
			for _, share := range []int{2, 3} {
				one, capped := run(false, stake, pot, share)
				two, _ := run(true, stake, pot, share)
				if capped {
					t.Logf("capped (documented limit): stake %6d pot %7d share %d/9: one identity %d, split over two %d", stake, pot, share, one, two)
					continue
				}
				under++
				if two > one {
					t.Fatalf("INVARIANT FAILS (split-neutral): stake %d pot %d share %d: split pays %d > one identity %d", stake, pot, share, two, one)
				}
				t.Logf("under the cap: stake %6d pot %7d share %d/9: one identity %d, split over two %d", stake, pot, share, one, two)
			}
		}
	}
	if under < 8 {
		t.Fatalf("only %d cases under the cap", under)
	}
	one, capped := run(false, 0, 5000000, 9) // 9 of 9 in 2 blocks: one identity is capped at 30 %
	two, _ := run(true, 0, 5000000, 9)
	t.Logf("above the cap (documented limit): one identity %d, split over two %d", one, two)
	if !capped || two <= one {
		t.Fatalf("the cap-split case did not exercise the cap")
	}
}

// the burn is locked: monotone, never sent, the SC never holds less than it, through every entrypoint
func TestR34PoolV3BurnLocked(t *testing.T) {
	r := p3Start(t, 7, "alice", "x")
	steps := []func(){
		func() { r.register("alice", plFee) },
		func() { r.fund("x", r.H/plLen, 999999) },
		func() { r.fund("x", r.H/plLen+3, 12345) },
		func() { r.lock("alice", 50000) },
		func() { r.rollover("x", r.H/plLen-6) },
	}
	for i := 0; i < 60; i++ {
		steps[i%len(steps)]()
		r.at(r.H + 137)
	}
	r.gen(r.H, []string{r.w.poolTag("alice")})
	r.drain()
	if r.w.held(r.sc, crypto.ZEROHASH) < r.burned {
		t.Fatalf("INVARIANT FAILS: held < burned")
	}
	code := gtCodeV3(t, "gt_pool.bas")
	for _, l := range strings.Split(code, "\n") {
		if strings.Contains(l, "SEND_DERO_TO_ADDRESS") && (strings.Contains(l, "burned") || !strings.Contains(l, "SIGNER()")) {
			t.Fatalf("a send that is not to the caller or touches the burn: %s", l)
		}
	}
}

// CRIT-08: one joint gas budget for every v3 entrypoint at its worst case (and gt_beacon v2), against the 10,000,000
// compute limit and the 20,000 storage gas a mainnet call can buy. Worst cases: a proof with maxtx txs, 9 new member
// keys and 9 new KeyHashes, a prover fee; a proof of 9 non-member tags (the u<h> list); chunk proofs at 704 bytes;
// Late with 9 credits; Fund / Register / Rollover writing 8 new pots and 8 new provenance keys; the beacon's longest
// key and value, new and overwritten (history), Transfer/Accept, SetHdr at 256 bytes.
func TestR34PoolV3GasBudget(t *testing.T) {
	names := []string{}
	for i := 0; i < 9; i++ {
		names = append(names, fmt.Sprintf("m%d", i))
	}
	r := p3Start(t, 9, append(names, "late")...)
	w, sc := r.w, r.sc
	gas := map[string][2]uint64{}
	note := func(k string, gc, gs uint64, err error) {
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		g := gas[k]
		if gc > g[0] {
			g[0] = gc
		}
		if gs > g[1] {
			g[1] = gs
		}
		gas[k] = g
	}
	callF := func(entry, who string, dero uint64, args ...rpc.Argument) {
		gc, gs, err := w.callFee(sc, entry, who, dero, 20000, args...)
		note("gt_pool:"+entry, gc, gs, err)
	}
	tags := make([]string, 10)
	for i, n := range names {
		callF("Register", n, plFee)
		callF("Lock", n, 1000000)
		tags[i] = w.poolTag(n)
	}
	tags[9] = "0000000000000000"
	note("gt_pool:Initialize", w.gas["gt_pool.bas:Initialize"][0], w.gas["gt_pool.bas:Initialize"][1], nil)
	h := plBase + plLen + 10
	for i := uint64(0); i < p3K; i++ {
		callF("Fund", "sponsor", 1000000, gtU("e", h/plLen+i)) // 8 new pots + 8 new Fs keys each
	}
	r.at(h)
	w.at(h)
	fin := make([]bool, 10)
	fin[9] = true
	run := func(entry string, blid crypto.Hash, at uint64, who string, args ...rpc.Argument) {
		gc, gs, err := w.runAt(sc, blid, at, entry, who, 20000, args...)
		note("gt_pool:"+entry, gc, gs, err)
	}
	// (a) maxtx, 9 new members, 9 new KeyHashes, prover fee paid (prover m0 is a member)
	pb := p3Synth(t, r.ch.base[0], h-1, tags, []int{10, 11, 12, 13, 14, 15, 16, 17, 18, 19}, fin, make([]byte, 32), int(p3MaxTx))
	cb := p3Synth(t, r.ch.base[0], h, tags, []int{20, 21, 22, 23, 24, 25, 26, 27, 28, 29}, fin, pb.id[:], int(p3MaxTx))
	run("Anchor", cb.id, h, "prover")
	var later crypto.Hash
	later[0] = 0xb0
	run("ProveBlock", later, h+1, "m0", gtU("h", h), gtS("hx", cb.hx), gtU("ntx", cb.ntx))
	run("ProveParent", later, h+1, "m0", gtU("h", h-1), gtS("hx", pb.hx), gtU("ntx", pb.ntx))
	// (b) 9 non-member tags (the late member's tag) in 704-byte chunk proofs, then Late with 9 credits
	lt := w.poolTag("late")
	lts := []string{lt, lt, lt, lt, lt, lt, lt, lt, lt, lt}
	h2 := h + 20
	pc := p3Synth(t, r.ch.base[0], h2-1, lts, []int{30, 31, 32, 33, 34, 35, 36, 37, 38, 39}, fin, make([]byte, 32), 3)
	cc := p3Synth(t, r.ch.base[0], h2, lts, []int{40, 41, 42, 43, 44, 45, 46, 47, 48, 49}, fin, pc.id[:], 3)
	if len(cc.raw) > 704 {
		t.Fatalf("chunk block %d bytes", len(cc.raw))
	}
	run("Anchor", cc.id, h2, "prover")
	run("ProveBlockC", later, h2+1, "m1", p3ChunkArgs(h2, cc.ntx, cc.raw)...)
	run("ProveParentC", later, h2+1, "m1", p3ChunkArgs(h2-1, pc.ntx, pc.raw)...)
	// (c) maxtx with 9 non-member tags (the u<h> list) and 9 new KeyHashes
	h3 := h + 40
	ub := p3Synth(t, r.ch.base[0], h3, []string{"1111111111111111", "2222222222222222", "3333333333333333", "4444444444444444",
		"5555555555555555", "6666666666666666", "7777777777777777", "8888888888888888", "9999999999999999", ""},
		[]int{50, 51, 52, 53, 54, 55, 56, 57, 58, 59}, fin, make([]byte, 32), int(p3MaxTx))
	run("Anchor", ub.id, h3, "prover")
	run("ProveBlock", later, h3+1, "m2", gtU("h", h3), gtS("hx", ub.hx), gtU("ntx", ub.ntx))
	w.at(h2 + 2)
	callF("Register", "late", plFee)
	callF("Late", "late", 0, gtU("h", h2))
	callF("Late", "late", 0, gtU("h", h2-1))
	if got := w.readU(sc, fmt.Sprintf("w%d_%s", h2/plLen, lt)); got != 18 {
		t.Fatalf("late credits %d", got)
	}
	w.at((h/plLen+1)*plLen + plGrace)
	for _, n := range names {
		callF("Claim", n, 0, gtU("e", h/plLen))
	}
	w.at((h/plLen+5)*plLen + plGrace)
	callF("Rollover", "x", 0, gtU("e", h/plLen)) // 8 new pots + Fr keys + Fo
	var tok crypto.Hash
	tok[0] = 0x42
	w.call(sc, "Anchor", "x", 0, map[crypto.Hash]uint64{tok: 5})
	callF("SweepAsset", "owner", 0, gtS("asset", fmt.Sprintf("%x", tok[:])), gtU("amt", 5))
	callF("Anchor", "x", 0)
	w.at(w.s.height + plLockh)
	callF("Unlock", "m0", 0)
	w2 := gtNew(t, "owner", "s1")
	w2.at(500)
	w2.s.height = 500
	w2.t = t
	bsc := w2.installV3("gt_beacon.bas", "owner")
	note("gt_beacon:Initialize", w2.gas["gt_beacon.bas:Initialize"][0], w2.gas["gt_beacon.bas:Initialize"][1], nil)
	bcall := func(entry, who string, args ...rpc.Argument) {
		gc, gs, err := w2.callFee(bsc, entry, who, 0, 20000, args...)
		note("gt_beacon:"+entry, gc, gs, err)
	}
	k32, v512 := strings.Repeat("k", 32), strings.Repeat("v", 512)
	bcall("Publish", "owner", gtS("k", k32), gtS("v", v512), gtU("from", 1), gtU("upto", 2))
	bcall("Publish", "owner", gtS("k", k32), gtS("v", strings.Repeat("w", 512)), gtU("from", 1), gtU("upto", 3)) // overwrite: history
	bcall("Subscribe", "s1")
	bcall("Unsubscribe", "s1")
	bcall("SetHdr", "owner", gtS("d", strings.Repeat("d", 256)), gtS("i", strings.Repeat("i", 256)))
	bcall("Transfer", "owner", gtS("a", w2.addr["s1"].String()))
	bcall("Accept", "s1")
	keys := []string{}
	for k := range gas {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	t.Logf("CRIT-08 joint gas budget, worst case per entrypoint (limits: compute %d, storage %d):", vComputeLimit, vStorageLimit)
	t.Logf("%-26s %10s %7s %8s %7s", "entrypoint", "compute", "%", "storage", "%")
	for _, k := range keys {
		g := gas[k]
		t.Logf("%-26s %10d %6.1f%% %8d %6.1f%%", k, g[0], 100*float64(g[0])/float64(vComputeLimit), g[1], 100*float64(g[1])/float64(vStorageLimit))
		if g[0] >= vComputeLimit {
			t.Errorf("INVARIANT FAILS (gas): %s compute %d", k, g[0])
		}
		if g[1] > vStorageLimit { // R34 D-GT-44: Initialize included (installV3 now measures the real install)
			t.Errorf("INVARIANT FAILS (gas): %s storage %d", k, g[1])
		}
	}
	want := []string{"Initialize", "SetMcount", "SweepAsset", "Register", "Fund", "Anchor", "Lock", "Unlock", "ProveBlock", "ProveParent",
		"ProveBlockC", "ProveParentC", "Late", "Claim", "Rollover"}
	for _, e := range want {
		if e == "SetMcount" {
			continue // refused at mainnet heights by design (PA-04); its private-chain cost is a 1-key store
		}
		if _, ok := gas["gt_pool:"+e]; !ok {
			t.Errorf("gas budget misses gt_pool:%s", e)
		}
	}
}
