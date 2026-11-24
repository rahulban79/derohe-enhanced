package dvm

// R34 WS5 verifier fixes B1/B2 (2026-11-20; D-21 non-consensus: tests only).
//   B2  p4AuditInput: the pre-flight epoch in the form harness/gametheory/pool_audit.py reads on mainnet (every
//       storage variable as DERO.GetSC lists it, the SC balance, the proven blocks' bytes, the Lock/Unlock history and
//       the proof heights), with member tags pseudonymized consistently in keys, values and block bytes (8-byte
//       a5a5a5a5a5a5a5NN) and the address / block-id values dropped, so the record holds no address, key or full id.
//   B1  p4OperatorDrill / TestR34PoolV4OperatorNeutralDrill: the SAME blocks credited twice on the contract, once with
//       five operator tags locked (boosted to weight 200) and once without a lock, next to one outside member. The
//       outside member's claim is P0 W / TW with the boosted TW even when every operator claim is withheld, so
//       withholding is not neutral; the shortfall is exactly the unboosted claim minus the boosted one, the figure
//       pool_v4.neutrality() computes from W / w / P0 and the playbook pays as a make-whole.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"sort"
	"testing"

	"golang.org/x/crypto/sha3"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// p4Vars lists every variable of the pool exactly as DERO.GetSC's stringkeys do (r34_getsc_paging.go:135-151):
// Uint64 values as numbers, String values hex-encoded; the SC balance entries skipped.
func p4Vars(t *testing.T, w *gtWorld, sc crypto.Hash) map[string]interface{} {
	t.Helper()
	tr := w.s.cache[sc]
	if tr == nil {
		t.Fatalf("no SC tree for the pool")
	}
	out := map[string]interface{}{}
	c := tr.Cursor()
	for k, v, err := c.First(); err == nil; k, v, err = c.Next() {
		var vk, vv Variable
		if len(k) == 32 && len(v) == 8 {
			continue
		}
		if k[len(k)-1] < 0x3 || k[len(k)-1] >= 0x80 || vk.UnmarshalBinary(k) != nil || vv.UnmarshalBinary(v) != nil || vk.Type != String {
			continue
		}
		if vv.Type == Uint64 {
			out[vk.ValueString] = vv.ValueUint64
		} else {
			out[vk.ValueString] = hex.EncodeToString([]byte(vv.ValueString))
		}
	}
	return out
}

// p4Pseudo maps each member tag (16 hex) to a8-byte pseudonym, by sorted member name.
func p4Pseudo(r *p4Run) map[string]string {
	names := []string{}
	for n := range r.byName {
		names = append(names, n)
	}
	sort.Strings(names)
	out := map[string]string{}
	for i, n := range names {
		out[r.byName[n].tag] = fmt.Sprintf("a5a5a5a5a5a5a5%02x", i+1)
	}
	return out
}

func p4PseudoBytes(b []byte, ps map[string]string) []byte {
	for real, fake := range ps {
		rb, _ := hex.DecodeString(real)
		fb, _ := hex.DecodeString(fake)
		b = bytes.ReplaceAll(b, rb, fb)
	}
	return b
}

func p4PseudoStr(s string, ps map[string]string) string {
	for real, fake := range ps {
		s = string(bytes.ReplaceAll([]byte(s), []byte(real), []byte(fake)))
	}
	return s
}

// p4Binding (R34f-P1-F4): binds the audited (pseudonymized) bytes of proven block h to the block id the contract proved
// it against. The writer checks, with the full values, that SHA3-256 of the ORIGINAL bytes is b<h> (ProveBlock) or
// tip<h + 1> (ProveParent) (pproc line 40) and fails otherwise; the record keeps 12-hex prefixes only (no full id):
// kind / id12 = the stored id SHA3(original bytes) equals, pseudo_sha3_12 = SHA3 of the bytes written (which
// pool_v4.check_audit_input recomputes from the blob), pseudo_bytes_changed = the bytes the tag substitution changed.
func p4Binding(t *testing.T, vars map[string]interface{}, h uint64, raw, pb []byte) map[string]interface{} {
	t.Helper()
	s := sha3.Sum256(raw)
	sh := hex.EncodeToString(s[:])
	kind := ""
	for _, k := range []string{fmt.Sprintf("b%d", h), fmt.Sprintf("tip%d", h+1)} {
		if v, ok := vars[k].(string); ok && v == sh {
			kind = k[:1]
			if k[0] == 't' {
				kind = "tip"
			}
			break
		}
	}
	if kind == "" {
		t.Fatalf("R34f-P1-F4: proven block %d: SHA3 %s of its bytes is neither b%d nor tip%d", h, sh[:12], h, h+1)
	}
	ps := sha3.Sum256(pb)
	n := 0
	for i := range raw {
		if raw[i] != pb[i] {
			n++
		}
	}
	return map[string]interface{}{"kind": kind, "id12": sh[:12], "pseudo_sha3_12": hex.EncodeToString(ps[:])[:12],
		"pseudo_bytes_changed": n}
}

// p4AuditInput: the pool_audit state-file form of epoch e (see the file comment).
func p4AuditInput(r *p4Run, e uint64) map[string]interface{} {
	t := r.t
	t.Helper()
	ps := p4Pseudo(r)
	vars := map[string]interface{}{}
	all := p4Vars(t, r.w, r.sc)
	for k, v := range all {
		switch {
		case k == "owner" || len(k) > 4 && k[:4] == "tag_":
			v = hex.EncodeToString([]byte("sim"))
		case k[0] == 'b' && len(k) > 1 && k[1] >= '0' && k[1] <= '9', len(k) > 3 && k[:3] == "tip":
			continue // block ids: pool_audit reads blocks by height; a 64-hex id stays out of the record
		case k[0] == 'u' && len(k) > 1 && k[1] >= '0' && k[1] <= '9':
			raw, _ := hex.DecodeString(v.(string))
			v = hex.EncodeToString(p4PseudoBytes(raw, ps))
		}
		vars[p4PseudoStr(k, ps)] = v
	}
	blocks := map[string]interface{}{}
	for h := range r.pr {
		if h/plLen != e {
			continue
		}
		b := r.ch.b[h]
		pb := p4PseudoBytes(append([]byte{}, b.raw...), ps)
		blocks[fmt.Sprint(h)] = map[string]interface{}{"blob": hex.EncodeToString(pb), "txcount": b.ntx,
			"binding": p4Binding(t, all, h, b.raw, pb)}
	}
	ev := []map[string]interface{}{}
	for _, l := range r.locks {
		if l.OK {
			ev = append(ev, map[string]interface{}{"member": ps[r.byName[l.Who].tag], "h": l.H, "kind": "lock", "value": l.Dep, "T": l.T})
		}
	}
	for _, u := range r.unlocks {
		if u["ok"].(bool) {
			ev = append(ev, map[string]interface{}{"member": ps[r.byName[u["who"].(string)].tag], "h": u["h"], "kind": "unlock"})
		}
	}
	sort.SliceStable(ev, func(i, j int) bool { return ev[i]["h"].(uint64) < ev[j]["h"].(uint64) })
	exec := map[string]uint64{}
	for h, x := range r.proofH {
		if h/plLen == e {
			exec[fmt.Sprint(h)] = x
		}
	}
	return map[string]interface{}{"storage": vars, "balance": r.w.held(r.sc, crypto.ZEROHASH), "epoch": e, "blocks": blocks,
		"history": map[string]interface{}{"events": ev, "exec_h": exec},
		"note":    "pool_audit.py --state-file input: GetSC form, member tags pseudonymized (a5a5a5a5a5a5a5NN), addresses and block ids dropped"}
}

// p4DrillRun runs the drill chain once: o1..o5 (operator) and x1 (outside) registered, the operator tags locked on
// the 128,000 tier (full factor) when boost, one epoch of blocks with one miniblock of each, every member claiming
// with the outside member FIRST (so the operator claims are withheld when it claims). -> W, w, P0, claims by label.
func p4DrillRun(t *testing.T, boost bool) map[string]interface{} {
	S := uint64(100000)
	names := []string{"o1", "o2", "o3", "o4", "o5", "x1"}
	r := p4Start(t, 11, S, names...)
	for _, n := range names {
		r.register(n, plFee)
	}
	if boost {
		for _, n := range names[:5] {
			r.lock4(n, S, 128000)
		}
	}
	e := r.H/plLen + 2
	r.fund("sponsor", e, 1000000)
	tags := []string{}
	for _, n := range names {
		tags = append(tags, r.w.poolTag(n))
	}
	for k := uint64(0); k < 4; k++ {
		r.proveOne(e*plLen+10+40*k, tags)
	}
	r.at((e+1)*plLen + plGrace)
	order := append([]string{"x1"}, names[:5]...)
	W, wc, cl := map[string]uint64{}, map[string]uint64{}, map[string]uint64{}
	for i, n := range order {
		r.claim4(n, e)
		cl[n] = r.w.readU(r.sc, "c"+plKey(e, r.w.poolTag(n)))
		if i == 0 {
			if got, _ := r.w.vOptU(r.sc, fmt.Sprintf("P0_%d", e)); got == 0 {
				t.Fatalf("drill: no P0 snapshot after the first claim")
			}
		}
	}
	for _, n := range names {
		W[n], _ = r.w.vOptU(r.sc, "W"+plKey(e, r.w.poolTag(n)))
		wc[n], _ = r.w.vOptU(r.sc, "w"+plKey(e, r.w.poolTag(n)))
	}
	return map[string]interface{}{"W": W, "w": wc, "P0": r.w.readU(r.sc, fmt.Sprintf("P0_%d", e)), "cap": plCap, "claims": cl,
		"TW": r.w.readU(r.sc, fmt.Sprintf("TW%d", e)), "epoch": e}
}

func p4OperatorDrill(t *testing.T) map[string]interface{} {
	t.Helper()
	b, u := p4DrillRun(t, true), p4DrillRun(t, false)
	cb, cu := b["claims"].(map[string]uint64)["x1"], u["claims"].(map[string]uint64)["x1"]
	if b["P0"] != u["P0"] {
		t.Fatalf("drill: P0 %v vs %v", b["P0"], u["P0"])
	}
	if cu <= cb {
		t.Fatalf("drill: the operator boost did not cost the outside member anything (%d vs %d)", cb, cu)
	}
	for _, n := range []string{"o1", "o2", "o3", "o4", "o5"} {
		if b["W"].(map[string]uint64)[n] != 2*b["w"].(map[string]uint64)[n]*100 {
			t.Fatalf("drill: operator %s not at weight 200 per credit", n)
		}
	}
	return map[string]interface{}{"ours": []string{"o1", "o2", "o3", "o4", "o5"}, "outside": []string{"x1"},
		"boosted": b, "unboosted": u, "owed_atomic": cu - cb,
		"withheld_operator_claims_when_outside_claimed": true,
		"note": "x1 claims first in both runs (every operator claim still withheld): its claim is fixed by the boosted TW, so withholding does not restore it; the make-whole owed = unboosted claim - boosted claim"}
}

func TestR34PoolV4OperatorNeutralDrill(t *testing.T) {
	d := p4OperatorDrill(t)
	b, u := d["boosted"].(map[string]interface{}), d["unboosted"].(map[string]interface{})
	P0 := b["P0"].(uint64)
	W := b["W"].(map[string]uint64)
	TW := b["TW"].(uint64)
	var boost uint64
	for _, n := range d["ours"].([]string) {
		boost += W[n] - 100*b["w"].(map[string]uint64)[n]
	}
	ent := vMin(P0*W["x1"]/TW, P0*plCap/100)
	cf := vMin(P0*W["x1"]/(TW-boost), P0*plCap/100)
	if ent != b["claims"].(map[string]uint64)["x1"] || cf != u["claims"].(map[string]uint64)["x1"] || cf-ent != d["owed_atomic"].(uint64) {
		t.Fatalf("make-whole formula: entitled %d counterfactual %d vs contract %v / %v", ent, cf, b["claims"], u["claims"])
	}
	t.Logf("drill: P0 %d, TW %d boosted / %d unboosted, x1 claim %d boosted vs %d unboosted: owed %d", P0, TW, u["TW"], ent, cf, cf-ent)
}
