package walletapi

import (
	"errors"
	"math/big"
	"runtime"
	"testing"
	"time"

	"github.com/deroproject/derohe/blockchain"
	"github.com/deroproject/derohe/cryptography/bn256"
	"github.com/deroproject/derohe/cryptography/crypto"
)

// r35 B302 (WA-05): the bound covers every balance the chain can ever hold.
func TestR35DecodeBoundCoversMaxSupply(t *testing.T) {
	for _, h := range []uint64{0, 1, 7504640, 1 << 30, 1 << 40} {
		if s := blockchain.CalcSupply(h); s > MAX_DECODABLE_BALANCE {
			t.Fatalf("CalcSupply(%d) = %d exceeds MAX_DECODABLE_BALANCE %d", h, s, MAX_DECODABLE_BALANCE)
		}
	}
}

// r35 B302 (WA-05): a point of no balance up to the bound ends with ErrBalanceUndecodable (both search paths), and a
// balance below the bound still decodes.
func TestR35LookupBounded(t *testing.T) {
	tbl := Initialize_LookupTable(1, 1<<16)
	per := uint64(1 << 16)
	saved := MAX_DECODABLE_BALANCE
	defer func() { MAX_DECODABLE_BALANCE = saved }()
	MAX_DECODABLE_BALANCE = per * 4000 // past the sequential batches, so the parallel path runs too
	pt := func(v uint64) *bn256.G1 { return new(bn256.G1).ScalarMult(crypto.G, new(big.Int).SetUint64(v)) }

	for _, procs := range []int{1, 4} {
		old := runtime.GOMAXPROCS(procs)
		start := time.Now()
		b, err := tbl.LookupChecked(pt(MAX_DECODABLE_BALANCE*1000), 0)
		took := time.Since(start)
		if !errors.Is(err, ErrBalanceUndecodable) || b != 0 {
			runtime.GOMAXPROCS(old)
			t.Fatalf("procs %d: balance %d err %v, want ErrBalanceUndecodable", procs, b, err)
		}
		if took > 60*time.Second {
			runtime.GOMAXPROCS(old)
			t.Fatalf("procs %d: bounded search took %s", procs, took)
		}
		v := MAX_DECODABLE_BALANCE - 12345
		if b, err := tbl.LookupChecked(pt(v), 0); err != nil || b != v {
			runtime.GOMAXPROCS(old)
			t.Fatalf("procs %d: in-bound balance %d decoded as %d err %v", procs, v, b, err)
		}
		runtime.GOMAXPROCS(old)
		t.Logf("procs %d: undecodable answered in %s", procs, took)
	}
	if b := tbl.Lookup(pt(MAX_DECODABLE_BALANCE*1000), 0); b != 0 {
		t.Fatalf("Lookup of an undecodable point = %d, want 0", b)
	}
}
