// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package crypto

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/deroproject/derohe/cryptography/bn256"
)

// Round 36 (rft BD1 / BD2, disclosure track FX-F1 / FX-F2, B187 note 2): TEST-ONLY design prototypes of the fork
// fixes of the range-proof soundness class (CL-RANGEPROOF). Nothing here is called by the verifier or the prover:
// proof_verify.go (u_x := H^o) and proof_generate.go are unchanged (consensus, guard S1). Honest proofs only; there is
// no forged proof and no forgery recipe in this file.
//
// FX-F1: the inner-product argument's base u is derived from its own hash-to-point label (a label no other generator
// uses) instead of being the blinding base H scaled by the challenge. B187 note 2: a base derived from G (or from H,
// Gs, Hs) by any public scalar is NOT independent, since its discrete log to that generator is known.
// FX-F2: the challenge that seeds the inner-product challenges binds the blinding scalar mu (with t-hat and s_tau).

const fxf1Label = PROTOCOL_CONSTANT + "IPA-U" // r36 prototype label (the generators use "G", "H", "G"+i, "H"+i)

// fxf1Base is one design candidate of the inner-product base: how it is derived, from what, and the point.
type fxf1Base struct {
	method string // "hash-to-point" (independent) or "scalar-of" (a public multiple of an existing generator)
	of     string // the label hashed, or the generator scaled
	point  *bn256.G1
}

// fxf1Design is the FX-F1 candidate under test.
func fxf1Design(gp *GeneratorParams, o *big.Int) fxf1Base {
	return fxf1Base{method: "hash-to-point", of: fxf1Label, point: HashToPoint(HashtoNumber([]byte(fxf1Label)))}
}

// fxf1Independent judges a candidate: derived by hash-to-point from a label no generator uses, and equal to none of
// G, H, Gs[i], Hs[i], H^o, G^o (o the challenge). A "scalar-of" candidate is refused whatever it scales (B187 note 2).
func fxf1Independent(b fxf1Base, gp *GeneratorParams, o *big.Int) string {
	if b.method != "hash-to-point" {
		return "derived as a public multiple of " + b.of + ": its discrete log to that generator is known (B187 note 2)"
	}
	if b.of == PROTOCOL_CONSTANT+"G" || b.of == PROTOCOL_CONSTANT+"H" {
		return "label shared with a generator"
	}
	same := func(p *bn256.G1) bool { return bytes.Equal(p.Marshal(), b.point.Marshal()) }
	if same(gp.G) || same(gp.H) || same(new(bn256.G1).ScalarMult(gp.H, o)) || same(new(bn256.G1).ScalarMult(gp.G, o)) {
		return "equals G, H, G^o or H^o"
	}
	for i := range gp.Gs.vector {
		if same(gp.Gs.vector[i]) || same(gp.Hs.vector[i]) {
			return "equals a vector generator"
		}
	}
	return ""
}

func TestR36FXF1IndependentBaseStructural(t *testing.T) {
	gp := NewGeneratorParams(128)
	o := reducedhash([]byte("r36 fxf1 structural challenge"))
	if why := fxf1Independent(fxf1Design(gp, o), gp, o); why != "" {
		t.Fatalf("the FX-F1 design base is not independent: %s", why)
	}
	// B187 note 2: candidates built from an existing generator by a public scalar are refused, as is today's H^o
	for _, c := range []fxf1Base{
		{"scalar-of", "G", new(bn256.G1).ScalarMult(gp.G, HashtoNumber([]byte(fxf1Label)))},
		{"scalar-of", "H", new(bn256.G1).ScalarMult(gp.H, o)}, // proof_verify.go:430 u_x := H^o
	} {
		if fxf1Independent(c, gp, o) == "" {
			t.Errorf("a base that is a public multiple of %s was judged independent", c.of)
		}
	}
	// and a hash-to-point label that collides with a generator's label is refused
	if fxf1Independent(fxf1Base{"hash-to-point", PROTOCOL_CONSTANT + "H", gp.H}, gp, o) == "" {
		t.Error("a base hashed from the H label was judged independent")
	}
}

// honest proof: the inner-product argument (proof_innerproduct.go, exported prover and verifier, unchanged) proves
// and verifies with the FX-F1 base, and the proof is bound to that base (it does not verify against H^o).
func TestR36FXF1HonestInnerProduct(t *testing.T) {
	const n = 16
	gp := NewGeneratorParams(n)
	o := reducedhash([]byte("r36 fxf1 honest challenge"))
	u := fxf1Design(gp, o).point
	var as, bs []*big.Int
	for i := 0; i < n; i++ {
		as, bs = append(as, RandomScalarFixed()), append(bs, RandomScalarFixed())
	}
	a, b := NewFieldVector(as), NewFieldVector(bs)
	c := a.InnerProduct(b)
	P := new(bn256.G1).Add(gp.Gs.Commit(as), gp.Hs.Commit(bs))
	P = new(bn256.G1).Add(P, new(bn256.G1).ScalarMult(u, c))
	var ip InnerProduct
	ip.generateInnerProductProof(NewGeneratorParams3(u, gp.Gs, gp.Hs), P, a, b, o)
	verify := func(base *bn256.G1) (ok bool) {
		defer func() {
			if recover() != nil { // Verify panics on a failed comparison (proof_innerproduct.go)
				ok = false
			}
		}()
		return ip.Verify(gp.Hs.vector, base, P, o, gp)
	}
	if !verify(u) {
		t.Fatal("an honest inner-product proof under the FX-F1 base does not verify")
	}
	if verify(new(bn256.G1).ScalarMult(gp.H, o)) {
		t.Fatal("the FX-F1 proof also verifies against H^o: the base is not bound")
	}
}

// FX-F2 prototype: the seed of the inner-product challenges binds mu, t-hat and s_tau (encoded) after c.
func fxf2Seed(c, mu, that, stau *big.Int) []byte {
	var in []byte
	in = append(in, ConvertBigIntToByte(c)...)
	in = append(in, ConvertBigIntToByte(mu)...)
	in = append(in, ConvertBigIntToByte(that)...)
	in = append(in, ConvertBigIntToByte(stau)...)
	return in
}

func TestR36FXF2SeedBindsBlinding(t *testing.T) {
	c, mu, th, st := RandomScalarFixed(), RandomScalarFixed(), RandomScalarFixed(), RandomScalarFixed()
	seed := fxf2Seed(c, mu, th, st)
	for name, x := range map[string]*big.Int{"mu": mu, "t-hat": th, "s_tau": st} {
		if !bytes.Contains(seed, ConvertBigIntToByte(x)) {
			t.Errorf("the FX-F2 challenge seed does not contain the encoded %s", name)
		}
	}
	// two transcripts that differ only in mu derive different inner-product challenges
	if reducedhash(seed).Cmp(reducedhash(fxf2Seed(c, new(big.Int).Add(mu, big.NewInt(1)), th, st))) == 0 {
		t.Error("changing mu does not change the challenge")
	}
}
