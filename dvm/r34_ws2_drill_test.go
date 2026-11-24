package dvm

// R34 WS2 drills (dero-game-theory-rft, the user's concern 1, 2026-11-20). D-21 NON-CONSENSUS: tests only; no contract,
// DVM semantics or gas change. The Python tools decide, the CURRENT contract source executes the decision:
//
//	TestR34WatchDrill        playbooks/gt_watch.py --drill: the GT-B60 watcher's decisions (gt_external.b60_rule) on
//	                         planted claims, executed on gt_attest v3. A definite over-claim must end REJECTED (status
//	                         3: the challenge upheld by honest jurors); a final-band (v3) or honest claim is not challenged
//	                         and is FINALIZED (status 2): zero false challenges.
//	TestR34SponsorPreflight  playbooks/gt_sponsor.py preflight: the tip schedule's gt_beacon v2 Publish calls (the
//	                         schedule and the previous tip txid prefixes in the value, append-only history), the escrowed
//	                         gt_pool v3 Fund(e..e+K) and the sponsor-only gt_prize v3 Fund, and the precondition that
//	                         the prize's "mat" is the gt_attest SCID.
//
// Input / output: JSON files named by GT_WATCH_DRILL_IN / GT_WATCH_DRILL_OUT and GT_SPONSOR_PREFLIGHT_IN /
// GT_SPONSOR_PREFLIGHT_OUT; without the variables each test runs its built-in scenario and writes nothing.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

type ws2Claim struct {
	K         uint64 `json:"k"`
	From      uint64 `json:"from"`
	Upto      uint64 `json:"upto"`
	H         uint64 `json:"h"`
	Challenge bool   `json:"challenge"`
	Reject    bool   `json:"juror_reject"` // the honest juror's vote, from the same headers (true = vote no)
	Name      string `json:"name"`
}

type ws2ClaimOut struct {
	Name       string `json:"name"`
	I          uint64 `json:"i"`
	Status     uint64 `json:"status"`
	Minted     uint64 `json:"minted_delta"`
	Challenged bool   `json:"challenged"`
}

func ws2ReadJSON(t *testing.T, env string, v interface{}) bool {
	t.Helper()
	p := os.Getenv(env)
	if p == "" {
		return false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%s: %v", env, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", env, err)
	}
	return true
}

func ws2WriteJSON(t *testing.T, env string, v interface{}) {
	t.Helper()
	p := os.Getenv(env)
	if p == "" {
		return
	}
	b, _ := json.MarshalIndent(v, "", " ")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatalf("%s: %v", env, err)
	}
}

func TestR34WatchDrill(t *testing.T) {
	var in struct {
		Claims []ws2Claim `json:"claims"`
	}
	if !ws2ReadJSON(t, "GT_WATCH_DRILL_IN", &in) {
		in.Claims = []ws2Claim{ // the built-in scenario: 18 normal + 2 final miniblocks of the key in the range
			{Name: "honest", K: 18, From: 950, Upto: 999, H: 1000},
			{Name: "final-band", K: 20, From: 1950, Upto: 1999, H: 2000}, // R34c: v3 grandfathers the final band
			{Name: "over-claim", K: 23, From: 2950, Upto: 2999, H: 3000, Challenge: true, Reject: true},
		}
	}
	w, scid := at3Ready(t)
	for _, j := range []string{"j1", "j2"} {
		w.must(scid, "Stake", j, 200000, nil)
	}
	var out []ws2ClaimOut
	for i, c := range in.Claims {
		if i > 0 && c.H <= in.Claims[i-1].H+at3Window+at3Commitw+at3Revealw+1 {
			t.Fatalf("claim %s: heights must be spaced past the previous dispute", c.Name)
		}
		b := c.K * gtBond
		w.at(c.H)
		m0 := w.readU(scid, "minted")
		w.must(scid, "Claim", "miner", b, nil, gtU("from", c.From), gtU("upto", c.Upto), gtU("k", c.K))
		idx := uint64(i)
		if c.Challenge {
			w.at(c.H + at3Window) // the watcher's challenge lands inside the window (the last block it is accepted)
			w.must(scid, "Challenge", "chal", b, nil, gtU("i", idx))
			vote := uint64(1)
			if c.Reject {
				vote = 0
			}
			for _, j := range []string{"j1", "j2"} {
				w.vote(scid, idx, j, vote, "ws2"+j+c.Name)
			}
			w.at(c.H + at3Window + at3Commitw + 1)
			for _, j := range []string{"j1", "j2"} {
				w.must(scid, "RevealVote", j, 0, nil, gtU("i", idx), gtU("vote", vote), gtS("salt", "ws2"+j+c.Name))
			}
		}
		w.at(c.H + at3Window + at3Commitw + at3Revealw + 1)
		w.must(scid, "Finalize", "other", 0, nil, gtU("i", idx))
		if c.Challenge {
			for _, j := range []string{"j1", "j2"} {
				w.must(scid, "ClaimJuror", j, 0, nil, gtU("i", idx))
			}
		}
		out = append(out, ws2ClaimOut{Name: c.Name, I: idx, Status: w.readU(scid, "c"+r34itoa(idx)+"s"),
			Minted: w.readU(scid, "minted") - m0, Challenged: c.Challenge})
	}
	for k, o := range out {
		c := in.Claims[k]
		switch {
		case c.Challenge && c.Reject && (o.Status != 3 || o.Minted != 0):
			t.Fatalf("%s: a challenged over-claim ended status %d minted %d, want rejected (3) and nothing minted", o.Name, o.Status, o.Minted)
		case !c.Challenge && (o.Status != 2 || o.Minted != c.K*w.readU(scid, "reward")):
			t.Fatalf("%s: an unchallenged claim ended status %d minted %d, want finalized (2) and k x reward", o.Name, o.Status, o.Minted)
		}
	}
	at3Conserve(w, scid, "j1", "j2")
	ws2WriteJSON(t, "GT_WATCH_DRILL_OUT", map[string]interface{}{"claims": out, "source": "gametheory/contracts/gt_attest.bas (v3)"})
}

type ws2Tip struct {
	H    uint64 `json:"h"`
	K    string `json:"k"`
	V    string `json:"v"`
	From uint64 `json:"from"`
	Upto uint64 `json:"upto"`
}

type ws2Fund struct {
	H      uint64 `json:"h"`
	E      uint64 `json:"e"`
	Amount uint64 `json:"amount"`
}

func TestR34SponsorPreflight(t *testing.T) {
	var in struct {
		Tips      []ws2Tip  `json:"tips"`
		PoolFund  []ws2Fund `json:"pool_fund"`
		PrizeFund ws2Fund   `json:"prize_fund"`
	}
	if !ws2ReadJSON(t, "GT_SPONSOR_PREFLIGHT_IN", &in) {
		in.Tips = []ws2Tip{{H: 7930000, K: "tip", V: "tips T=3000 n=2 i=1 prev=-", From: 7929990, Upto: 7929999},
			{H: 7930001, K: "tip", V: "tips T=3000 n=2 i=2 prev=0123456789ab", From: 7929990, Upto: 7930000}}
		in.PoolFund = []ws2Fund{{H: 7930002, E: 7930002 / 400, Amount: 50000}, {H: 7930002, E: 7930002/400 + 1, Amount: 50000}}
		in.PrizeFund = ws2Fund{H: 7930003, Amount: 11000}
	}
	w := gtNew(t, "owner", "sponsor")
	w.at(7929000)
	bc := w.installV3("gt_beacon.bas", "owner")
	pool := w.installV3("gt_pool.bas", "owner")
	mat := w.installV3("gt_attest.bas", "owner")
	w.must(mat, "Freeze", "owner", 0, nil)
	pz := w.installV3("gt_prize.bas", "owner")
	w.must(pz, "SetMAT", "owner", 0, nil, gtS("scidhex", hex.EncodeToString(mat[:])))
	w.must(pz, "Freeze", "owner", 0, nil)
	res := map[string]interface{}{}
	for _, tp := range in.Tips {
		w.at(tp.H)
		w.must(bc, "Publish", "owner", 0, nil, gtS("k", tp.K), gtS("v", tp.V), gtU("from", tp.From), gtU("upto", tp.Upto))
	}
	if n := len(in.Tips); n > 0 {
		k := in.Tips[n-1].K
		res["published"] = n
		res["latest"] = w.read(bc, "v_"+k)
		res["history_versions"] = w.readU(bc, "n_"+k)
		if w.read(bc, "v_"+k) != in.Tips[n-1].V || w.readU(bc, "n_"+k) != uint64(n-1) {
			t.Fatalf("beacon: latest %v versions %d, want the last tip and %d earlier versions", w.read(bc, "v_"+k), w.readU(bc, "n_"+k), n-1)
		}
	}
	var poolIn uint64
	for _, f := range in.PoolFund {
		w.at(f.H)
		w.must(pool, "Fund", "sponsor", f.Amount, nil, gtU("e", f.E))
		poolIn += f.Amount
	}
	if got := w.readU(pool, "inS"); got != poolIn {
		t.Fatalf("pool: sponsor inflow %d, want %d", got, poolIn)
	}
	res["pool_inS"] = poolIn
	res["pool_held"] = w.held(pool, crypto.ZEROHASH)
	if in.PrizeFund.Amount > 0 {
		w.at(in.PrizeFund.H)
		rd := w.readU(pz, "rd")
		before := w.readU(pz, "prize"+r34itoa(rd))
		w.must(pz, "Fund", "sponsor", in.PrizeFund.Amount, nil)
		res["prize_round"] = rd
		res["prize_funded"] = w.readU(pz, "prize"+r34itoa(rd)) - before
		if w.readU(pz, "prize"+r34itoa(rd))-before != in.PrizeFund.Amount {
			t.Fatalf("prize: round %d funded %d, want %d", rd, w.readU(pz, "prize"+r34itoa(rd))-before, in.PrizeFund.Amount)
		}
	}
	matOK := w.read(pz, "mat") == string(mat[:])
	if !matOK {
		t.Fatalf("prize mat is not the gt_attest SCID")
	}
	res["mat_is_attest"] = matOK
	ws2WriteJSON(t, "GT_SPONSOR_PREFLIGHT_OUT", res)
}
