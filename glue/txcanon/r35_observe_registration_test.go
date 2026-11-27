package txcanon

// R35 B380 (finding CPT35-02): Observe (accepted-block txs) now counts registrations that the mempool rule refuses,
// by class, and still refuses nothing (its verdict is the round-trip verdict as before).

import (
	"math/big"
	"testing"

	"github.com/deroproject/derohe/cryptography/bn256"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/transaction"
)

func r35_counts() map[string]uint64 {
	out := map[string]uint64{}
	for k, c := range blockRegNonCanonical {
		out[k] = c.(interface{ Get() uint64 }).Get()
	}
	return out
}

func TestR35ObserveRegistrationClasses(t *testing.T) {
	x, canon, alias := r23b_alias(t)
	good := r23b_registration(x, canon)

	sup := *good
	s := new(big.Int).Add(new(big.Int).SetBytes(good.S[:]), bn256.Order)
	if s.BitLen() > 256 {
		t.Skip("S+Order does not fit 32 bytes for this signature")
	}
	crypto.FillBytes(s, sup.S[:])

	cup := *good
	c := new(big.Int).Add(new(big.Int).SetBytes(good.C[:]), bn256.Order)
	if c.BitLen() > 256 {
		t.Skip("C+Order does not fit 32 bytes")
	}
	crypto.FillBytes(c, cup.C[:])

	xp := new(big.Int).Add(new(big.Int).SetBytes(canon[:32]), bn256.P)
	if xp.BitLen() > 256 {
		t.Skip("x+P does not fit 32 bytes for this key")
	}
	ienc := make([]byte, 33)
	xp.FillBytes(ienc[:32])

	cases := []struct {
		name  string
		tx    *transaction.Transaction
		class string
	}{
		{"canonical", good, ""},
		{"alias flag", r23b_registration(x, alias), RegAliasFlag},
		{"S+Order", &sup, RegSUnreduced},
		{"C+Order", &cup, RegCUnreduced},
		{"x+P", r23b_registration(x, ienc), RegIdentity},
		{"undecodable", r23b_registration(x, make([]byte, 33)), RegUndecodable},
	}
	for _, k := range cases {
		if got := registration_class(k.tx); got != k.class {
			t.Fatalf("%s: class %q, want %q", k.name, got, k.class)
		}
		raw := k.tx.Serialize()
		var dec transaction.Transaction
		if err := decode(&dec, raw); err != nil && k.class != RegUndecodable {
			t.Fatalf("%s: premise: decodes: %v", k.name, err)
		}
		before := r35_counts()
		_, _, wantErr := roundtrip(raw, k.tx) // Observe's verdict is the round-trip verdict, unchanged
		if err := Observe(raw, k.tx); (err == nil) != (wantErr == nil) {
			t.Fatalf("%s: Observe verdict %v, round-trip verdict %v", k.name, err, wantErr)
		}
		after := r35_counts()
		for cl := range after {
			want := before[cl]
			if cl == k.class {
				want++
			}
			if after[cl] != want {
				t.Fatalf("%s: counter %s %d -> %d, want %d", k.name, cl, before[cl], after[cl], want)
			}
		}
		// the mempool rule refuses exactly the non-canonical classes (unchanged)
		if _, err := Check(raw, k.tx); (err == ErrNonCanonicalRegistration) != (k.class != "") {
			t.Fatalf("%s: Check %v", k.name, err)
		}
	}
	var n transaction.Transaction
	n.TransactionType = transaction.NORMAL
	if registration_class(&n) != "" {
		t.Fatal("a non-registration has a registration class")
	}
}
