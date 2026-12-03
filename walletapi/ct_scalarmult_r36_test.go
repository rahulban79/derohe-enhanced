package walletapi

// r36 B299: the wallet-local fixed-window multiplication by the secret key (ct_scalarmult_r36.go).

import (
	"bytes"
	"crypto/rand"
	"math"
	"math/big"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/deroproject/derohe/cryptography/bn256"
	"github.com/deroproject/derohe/cryptography/crypto"
)

func r36_rand_scalar(t testing.TB) *big.Int {
	k, err := rand.Int(rand.Reader, bn256.Order)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func r36_edge_scalars() []*big.Int {
	r := bn256.Order
	one := big.NewInt(1)
	two256 := new(big.Int).Lsh(one, 256)
	nib := new(big.Int)
	for i := 0; i < 63; i++ { // every nibble 0xf below r
		nib.Lsh(nib, 4).Or(nib, big.NewInt(0xf))
	}
	out := []*big.Int{big.NewInt(0), big.NewInt(1), big.NewInt(2), big.NewInt(15), big.NewInt(16), big.NewInt(17),
		big.NewInt(255), big.NewInt(256), new(big.Int).Sub(r, one), new(big.Int).Set(r), new(big.Int).Add(r, one),
		new(big.Int).Lsh(one, 191), new(big.Int).Lsh(one, 192), new(big.Int).Lsh(one, 253),
		new(big.Int).Sub(two256, one), nib, new(big.Int).Mul(r, big.NewInt(3))}
	return out
}

func r36_eq(a, b *bn256.G1) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }

// KAT: equal to bn256.ScalarMult on 10,000 random (point, scalar) pairs plus the edge scalars on several points.
func TestR36CtScalarMultEqualsBn256(t *testing.T) {
	n := 10000
	if testing.Short() {
		n = 500
	}
	for i := 0; i < n; i++ {
		p := new(bn256.G1).ScalarMult(crypto.G, r36_rand_scalar(t))
		k := r36_rand_scalar(t)
		if got, want := ct_scalar_mult(p, k), new(bn256.G1).ScalarMult(p, k); !r36_eq(got, want) {
			t.Fatalf("pair %d: k %x differs", i, k)
		}
	}
	points := []*bn256.G1{crypto.G, crypto.HashToPoint(crypto.HashtoNumber([]byte("r36 B299")))}
	for i := 0; i < 3; i++ {
		points = append(points, new(bn256.G1).ScalarMult(crypto.G, r36_rand_scalar(t)))
	}
	for _, p := range points {
		for _, k := range r36_edge_scalars() {
			if got, want := ct_scalar_mult(p, k), new(bn256.G1).ScalarMult(p, k); !r36_eq(got, want) {
				t.Fatalf("edge scalar %x differs", k)
			}
		}
	}
	inf := new(bn256.G1).ScalarMult(crypto.G, big.NewInt(0))
	if got := ct_scalar_mult(inf, r36_rand_scalar(t)); !r36_eq(got, inf) {
		t.Fatal("infinity times k is not infinity")
	}
	// the input point is not modified
	p := new(bn256.G1).ScalarMult(crypto.G, big.NewInt(77))
	before := p.Marshal()
	ct_scalar_mult(p, r36_rand_scalar(t))
	if !bytes.Equal(before, p.Marshal()) {
		t.Fatal("ct_scalar_mult changed its input point")
	}
}

func TestR36CtSharedSecretEqualsCrypto(t *testing.T) {
	for i := 0; i < 200; i++ {
		k := r36_rand_scalar(t)
		peer := new(bn256.G1).ScalarMult(crypto.G, r36_rand_scalar(t))
		if ct_shared_secret(k, peer) != crypto.GenerateSharedSecret(k, peer) {
			t.Fatalf("shared secret %d differs", i)
		}
	}
}

// The wiring and the table read: every wallet multiplication by Keys.Secret in walletapi goes through ct_scalar_mult,
// and the window loop reads the table only through ct_select's full scan.
func TestR36CtScalarMultWiredAndScanned(t *testing.T) {
	secret_mult := regexp.MustCompile(`ScalarMult\([^\n]*Keys\.Secret|GenerateSharedSecret\(w\.account\.Keys\.Secret`)
	for _, f := range []string{"daemon_communication.go", "r31_wallet_keys.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(b), "\n") {
			if secret_mult.MatchString(l) {
				t.Fatalf("%s:%d multiplies by the secret key with the variable-time path: %s", f, i+1, strings.TrimSpace(l))
			}
		}
		if f == "daemon_communication.go" && (strings.Count(string(b), "ct_scalar_mult(") != 2 || strings.Count(string(b), "ct_shared_secret(w.account.Keys.Secret") != 2) {
			t.Fatalf("%s: want 2 ct_scalar_mult and 2 ct_shared_secret call sites", f)
		}
	}
	b, err := os.ReadFile("ct_scalarmult_r36.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	sel := src[strings.Index(src, "func ct_select("):]
	sel = sel[:strings.Index(sel, "\n}\n")]
	if !strings.Contains(sel, "for j := 0; j < 16; j++ {") || !strings.Contains(sel, "subtle.ConstantTimeCopy(subtle.ConstantTimeEq(int32(j), int32(w)), out, table[j][:])") {
		t.Fatal("ct_select no longer scans all 16 entries with a constant-time copy")
	}
	mult := src[strings.Index(src, "func ct_scalar_mult("):]
	mult = mult[:strings.Index(mult, "\n}\n")]
	if regexp.MustCompile(`table\[w\]|if w\b|w == 0|w != 0`).MatchString(mult) {
		t.Fatal("ct_scalar_mult indexes the table by, or branches on, the secret digit")
	}
}

// dudect-style timing smoke test, REPORT-ONLY: Welch's t between a fixed low-weight scalar class and a random class,
// interleaved in random order, for ct_scalar_mult and for the upstream bn256.ScalarMult. |t| > 4.5 is the usual dudect
// "leak detected" threshold; this test logs the numbers and never fails on them (a laptop is a noisy lab).
func TestR36CtScalarMultTimingSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("timing smoke test")
	}
	n := 1500
	p := new(bn256.G1).ScalarMult(crypto.G, r36_rand_scalar(t))
	fixed := new(big.Int).Lsh(big.NewInt(1), 200) // low weight: 63 zero digits
	type acc struct{ n, mean, m2 float64 }
	add := func(a *acc, x float64) {
		a.n++
		d := x - a.mean
		a.mean += d / a.n
		a.m2 += d * (x - a.mean)
	}
	welch := func(a, b acc) float64 {
		va, vb := a.m2/(a.n-1), b.m2/(b.n-1)
		return (a.mean - b.mean) / math.Sqrt(va/a.n+vb/b.n)
	}
	for _, impl := range []struct {
		name string
		f    func(*bn256.G1, *big.Int) *bn256.G1
	}{{"ct_scalar_mult", ct_scalar_mult}, {"bn256.ScalarMult", func(q *bn256.G1, k *big.Int) *bn256.G1 { return new(bn256.G1).ScalarMult(q, k) }}} {
		var c0, c1 acc
		var coin [1]byte
		for i := 0; i < 2*n; i++ {
			rand.Read(coin[:])
			k := fixed
			if coin[0]&1 == 1 {
				k = r36_rand_scalar(t)
			}
			t0 := time.Now()
			impl.f(p, k)
			d := float64(time.Since(t0).Nanoseconds())
			if coin[0]&1 == 1 {
				add(&c1, d)
			} else {
				add(&c0, d)
			}
		}
		t.Logf("timing smoke %-17s fixed mean %.0f ns (n %d), random mean %.0f ns (n %d), Welch t = %.2f (report-only; |t| > 4.5 = dudect leak signal)",
			impl.name, c0.mean, int(c0.n), c1.mean, int(c1.n), welch(c0, c1))
	}
}
