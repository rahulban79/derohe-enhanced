package blockchain

import (
	"math/big"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// r36 (B385): pins for the PoW target arithmetic the page did not cover (blockchain risk coverage 10/35). A hash passes
// CheckPowHash exactly when its little-endian value is <= 2^256 / difficulty; the boundary and the zero-difficulty
// panic are fixed here, so a change of the comparison, the shift or the division is a test failure, not a silent
// change of which miniblocks carry enough work. Test-only: no consensus code changes.

// le_hash is the crypto.Hash whose HashToBig value is v (HashToBig reads the hash as little-endian).
func le_hash(t *testing.T, v *big.Int) (h crypto.Hash) {
	b := v.Bytes()
	if len(b) > len(h) {
		t.Fatalf("value %s does not fit 32 bytes", v)
	}
	for i := range b { // big-endian bytes -> little-endian hash
		h[i] = b[len(b)-1-i]
	}
	return h
}

func TestR36ConvertDifficultyToBigIsTwoTo256OverD(t *testing.T) {
	two256 := new(big.Int).Lsh(big.NewInt(1), 256)
	for _, d := range []uint64{1, 2, 3, 1000, 1 << 40, ^uint64(0)} {
		want := new(big.Int).Div(two256, new(big.Int).SetUint64(d))
		if got := ConvertDifficultyToBig(d); got.Cmp(want) != 0 {
			t.Fatalf("ConvertDifficultyToBig(%d) = %s, want 2^256/d = %s", d, got, want)
		}
		if got := ConvertIntegerDifficultyToBig(new(big.Int).SetUint64(d)); got.Cmp(want) != 0 {
			t.Fatalf("ConvertIntegerDifficultyToBig(%d) = %s, want %s", d, got, want)
		}
	}
	for name, f := range map[string]func(){
		"ConvertDifficultyToBig(0)":        func() { ConvertDifficultyToBig(0) },
		"ConvertIntegerDifficultyToBig(0)": func() { ConvertIntegerDifficultyToBig(big.NewInt(0)) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s did not panic: a zero difficulty must never yield a target", name)
				}
			}()
			f()
		}()
	}
}

func TestR36CheckPowHashBoundary(t *testing.T) {
	for _, d := range []uint64{1000, 123457, 1 << 33} {
		target := ConvertDifficultyToBig(d)
		at := le_hash(t, target)
		above := le_hash(t, new(big.Int).Add(target, big.NewInt(1)))
		below := le_hash(t, new(big.Int).Sub(target, big.NewInt(1)))
		bd := new(big.Int).SetUint64(d)
		if !CheckPowHash(at, d) || !CheckPowHashBig(at, bd) {
			t.Fatalf("d=%d: a hash equal to the target must pass (<=)", d)
		}
		if !CheckPowHash(below, d) || !CheckPowHashBig(below, bd) {
			t.Fatalf("d=%d: a hash below the target must pass", d)
		}
		if CheckPowHash(above, d) || CheckPowHashBig(above, bd) {
			t.Fatalf("d=%d: a hash one above the target must fail", d)
		}
	}
	var zero, max crypto.Hash
	for i := range max {
		max[i] = 0xff
	}
	if !CheckPowHash(zero, ^uint64(0)) || CheckPowHash(max, 2) {
		t.Fatalf("the all-zero hash passes any difficulty and the all-ones hash fails difficulty 2")
	}
}
