package walletapi

// r36 B299 (R31 d1, B278 (5)): a wallet-local fixed-window scalar multiplication for the wallet's SECRET key.
//
// bn256.G1.ScalarMult (cryptography/bn256/curve.go curvePoint.Mul) is variable-time: it splits the scalar with a
// big.Int lattice decomposition (curveLattice.Multi) and then branches on every digit (a zero digit skips the add).
// The node only multiplies public values, but the wallet multiplies by its secret key on two paths: balance decryption
// (DecodeEncryptedBalance_Checked, Right * secret) and the sender-side r recomputation of a spent payload
// (daemon_communication.go, HashToPoint(...) * secret); also the two payment-proof shared keys of a received payload
// (crypto.GenerateSharedSecret(secret, D or the ephemeral point)) and the key check on every wallet open (G * secret). cryptography/ is consensus-listed and stays unchanged, so this
// file builds the multiplication from the exported G1 API only (Add, Neg, Set, Marshal, Unmarshal):
//
//   - the secret is reduced to a fixed 32-byte big-endian array (FillBytes) and read as 64 fixed 4-bit windows; no
//     branch and no loop bound in this file depends on a secret value;
//   - every window digit d is offset to d + 16 (16..31), so the added table point is never the point at infinity
//     and every window performs the same 4 doublings and 1 addition; the offset sum C = 16 * (16^64 - 1) / 15 is a
//     public constant and its multiple C*P (public point times public scalar) is subtracted once at the end;
//   - the table T[j] = (16 + j) * P (public) is marshalled once; each window reads ALL 16 entries and keeps one with
//     crypto/subtle.ConstantTimeCopy (no secret-indexed memory access), then Unmarshals the selected 64 bytes.
//
// Residual (what this does NOT achieve, stated exactly):
//   - G1.Add (curvePoint.Add) branches on an operand at infinity and on equal operands (it then doubles); with the
//     offset digits neither occurs except when a partial sum is 0 or equals the table point mod r, which has
//     negligible probability for a uniformly random secret (about 64 / r). The comparisons use Go array equality,
//     whose early exit depends on the first differing word of field values (both operands secret-derived).
//   - G1.Unmarshal's modulus check (gfP.Unmarshal) exits at the first word that differs from p; for the 16 public
//     table points that is the top word unless a coordinate's top word equals p's (about 2^-64 per point).
//   - big.Int.FillBytes walks the scalar's words; a secret below 2^192 has fewer words (probability ~2^-62).
//   - field arithmetic is constant-time only where cryptography/bn256 uses its assembly gfpMul (amd64, arm64); the
//     generic Go fallback (other GOARCH) is not reviewed here.
// So this removes the digit-dependent branches and the secret-indexed table read of the upstream path; it is not a
// proof of constant time. TestR36CtScalarMultTimingSmoke measures it (report-only).

import (
	"crypto/subtle"
	"math/big"

	"github.com/deroproject/derohe/cryptography/bn256"
	"github.com/deroproject/derohe/cryptography/crypto"
)

const ct_windows = 64 // 256 bits / 4

// ct_offset_C = sum_{i=0}^{63} 16 * 16^i, the public offset of the digits d + 16
var ct_offset_C = func() *big.Int {
	c := new(big.Int)
	sixteen := big.NewInt(16)
	pow := big.NewInt(1)
	for i := 0; i < ct_windows; i++ {
		c.Add(c, new(big.Int).Mul(sixteen, pow))
		pow.Mul(pow, sixteen)
	}
	return c
}()

var ct_infinity = make([]byte, 64) // G1.Marshal of the point at infinity

// ct_select copies table[w] into out reading every entry (w in 0..15).
func ct_select(out []byte, table *[16][64]byte, w int) {
	for j := 0; j < 16; j++ {
		subtle.ConstantTimeCopy(subtle.ConstantTimeEq(int32(j), int32(w)), out, table[j][:])
	}
}

// ct_scalar_bytes is k mod r as 32 big-endian bytes. A wallet secret is already reduced, so the Mod branch is the
// same for every real key.
func ct_scalar_bytes(k *big.Int) (out [32]byte) {
	if k.Sign() < 0 || k.Cmp(bn256.Order) >= 0 {
		k = new(big.Int).Mod(k, bn256.Order)
	}
	k.FillBytes(out[:])
	return
}

// ct_scalar_mult returns p * k for a SECRET k (see the file comment for what is and is not constant-time). It equals
// new(bn256.G1).ScalarMult(p, k) for every p and k (TestR36CtScalarMultEqualsBn256).
func ct_scalar_mult(p *bn256.G1, k *big.Int) *bn256.G1 {
	if subtle.ConstantTimeCompare(p.Marshal(), ct_infinity) == 1 { // p is public
		return new(bn256.G1).Set(p)
	}
	// table T[j] = (16 + j) * P, marshalled (public)
	var table [16][64]byte
	t := new(bn256.G1).Set(p)
	for i := 0; i < 4; i++ {
		t.Add(t, t) // 16 P
	}
	for j := 0; j < 16; j++ {
		copy(table[j][:], new(bn256.G1).Set(t).Marshal())
		t.Add(t, p)
	}
	kb := ct_scalar_bytes(k)
	buf := make([]byte, 64)
	sel := new(bn256.G1)
	acc := new(bn256.G1)
	for i := 0; i < ct_windows; i++ { // most significant window first
		b := kb[i/2]
		w := int(b>>4) & 0xf
		if i&1 == 1 { // public: the window position
			w = int(b) & 0xf
		}
		ct_select(buf, &table, w)
		if _, err := sel.Unmarshal(buf); err != nil {
			panic(err) // a table entry is always a valid point
		}
		if i == 0 { // public: the first window starts the accumulator
			acc.Set(sel)
			continue
		}
		for d := 0; d < 4; d++ {
			acc.Add(acc, acc)
		}
		acc.Add(acc, sel)
	}
	// subtract C * P (public point, public scalar: the variable-time multiplication leaks nothing secret)
	corr := new(bn256.G1).ScalarMult(p, ct_offset_C)
	return acc.Add(acc, corr.Neg(corr))
}

// ct_shared_secret is crypto.GenerateSharedSecret(secret, peer) with the multiplication by the wallet's SECRET done by
// ct_scalar_mult: Keccak256 of the compressed shared point (cryptography/crypto/userdata.go), bit-equal.
func ct_shared_secret(secret *big.Int, peer *bn256.G1) (shared_key [32]byte) {
	compressed := ct_scalar_mult(peer, secret).EncodeCompressed()
	if len(compressed) != 33 {
		panic("point compression needs to be fixed")
	}
	return crypto.Keccak256(compressed[:])
}
