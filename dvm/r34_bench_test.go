package dvm

// R34 dvm-perf (dero-game-theory-rft R34; D-21: tests only, no DVM semantics or gas change).
// Benchmarks of the DVM hot paths on the real game-theory contracts (gametheory/contracts/*.bas):
//   parse (ParseSmartContract), ReadSC (load + parse), Execute_sc_function of gt_pool ProveBlock over a real
//   mainnet block (testdata/r33_mainnet_blocks.json) and of gt_audit Settle n=32, TX_Storage load/store,
//   string/hex builtins, gas accounting, and the expression front end (go/parser.ParseExpr).
// Every execution benchmark runs on a fresh Tree_Wrapper over the same committed snapshot, so the measured call
// never commits and each iteration does identical work. The setup reuses the R32/R33 test helpers.
// Run: nice -n 15 go test ./dvm -run '^$' -bench R34 -benchmem -count=5

import (
	"fmt"
	"go/parser"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

var r34Contracts = []string{"gt_attest.bas", "gt_audit.bas", "gt_beacon.bas", "gt_pool.bas", "gt_prize.bas", "gt_service.bas"}

// r34T is a *testing.T for the setup helpers inside a benchmark (they only call Helper/Fatalf). A setup failure
// is caught by r34Check, which every benchmark runs on its measured call before the timer starts.
func r34T() *testing.T { return &testing.T{} }

// r34Exec is one call of entry under (blid, h) on fresh wrappers: nothing is committed. sc == nil re-reads and
// re-parses the stored code exactly as blockchain/transaction_execute.go:393 does.
func r34Exec(w *gtWorld, sc *SmartContract, scid, blid crypto.Hash, h uint64, entry, signer string, fee uint64, args ...rpc.Argument) (uint64, uint64, error, *Tree_Wrapper) {
	a := append(rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
		{Name: rpc.SCID, DataType: rpc.DataHash, Value: scid}, {Name: "entrypoint", DataType: rpc.DataString, Value: entry}}, args...)
	w_sc_tree := &Tree_Wrapper{Tree: w.s.sc_tree, Entries: map[string][]byte{}}
	w_sc_data_tree := Wrapped_tree(w.s.cache, w.s.ss, scid)
	var parsed SmartContract
	var balance uint64
	if sc == nil {
		balance, parsed, _ = ReadSC(w_sc_tree, w_sc_data_tree, scid)
	} else {
		parsed = *sc
	}
	var signer33 [33]byte
	if ad := w.addr[signer]; ad != nil {
		copy(signer33[:], ad.Compressed())
	}
	var txid crypto.Hash
	copy(txid[:], blid[:])
	txid[0] ^= 0xff
	gc, gs, err := Execute_sc_function(w_sc_tree, w_sc_data_tree, scid, h, h, 0, blid, txid, parsed, entry, 1, balance, signer33, map[crypto.Hash]uint64{}, a, fee, true)
	return gc, gs, err, w_sc_data_tree
}

// ---- fixtures

type r34Fixture struct {
	w     *gtWorld
	scid  crypto.Hash
	sc    SmartContract
	blid  crypto.Hash
	h     uint64
	entry string
	sign  string
	fee   uint64
	args  []rpc.Argument
}

func (f *r34Fixture) run(sc *SmartContract) (uint64, uint64, error, *Tree_Wrapper) {
	return r34Exec(f.w, sc, f.scid, f.blid, f.h, f.entry, f.sign, f.fee, f.args...)
}

// gt_pool: alice and bob registered, epoch funded, block 0 of the test data tagged (6 alice, 3 bob) and anchored;
// the measured call is ProveBlock of that block by "prover" (pproc: SHA3256 over the block, 10 miniblocks).
func r34PoolFixture(t *testing.T) *r34Fixture {
	p := r33PoolReady(t)
	w, sc := p.w, p.scid
	ta, tb := w.poolTag("alice"), w.poolTag("bob")
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Register", "bob", 1000, nil)
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1))
	rb := p.blk[0]
	hx, blid, _ := r33Tagged(t, rb, []string{ta, ta, ta, ta, ta, ta, tb, tb, tb})
	if _, _, err := w.runAt(sc, blid, rb.Height, "Anchor", "prover", 0); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	var later crypto.Hash
	later[0], later[1] = byte(rb.Height), 0x77
	f := &r34Fixture{w: w, scid: sc, blid: later, h: rb.Height + 1, entry: "ProveBlock", sign: "prover", fee: 20000,
		args: []rpc.Argument{gtU("h", rb.Height), gtS("hx", hx), gtU("ntx", rb.Txcount)}}
	_, f.sc, _ = ReadSC(&Tree_Wrapper{Tree: w.s.sc_tree, Entries: map[string][]byte{}}, w.data(sc), sc)
	return f
}

// gt_audit: a round of n entrants, all revealed; the measured call is Settle.
func r34AuditFixture(t *testing.T, n int, agree bool) *r34Fixture {
	names := r33Names("e", n)
	w, scid := r33AuditReady(t, uint64(n), names...)
	w.at(200)
	a := w.auditPost(scid, 100000, "good", "pepper")
	ans := func(nm string) string {
		if agree {
			return "good"
		}
		return "ans-" + nm
	}
	for _, nm := range names {
		w.auditEnter(scid, a, nm, ans(nm))
	}
	w.at(221)
	w.auditSponsor(scid, a, "good", "pepper")
	for j, nm := range names {
		w.auditReveal(scid, a, uint64(j), nm, ans(nm))
	}
	var blid crypto.Hash
	blid[0] = 0x34
	f := &r34Fixture{w: w, scid: scid, blid: blid, h: 241, entry: "Settle", sign: "owner", fee: 0, args: []rpc.Argument{gtU("a", a)}}
	_, f.sc, _ = ReadSC(&Tree_Wrapper{Tree: w.s.sc_tree, Entries: map[string][]byte{}}, w.data(scid), scid)
	return f
}

func r34Check(b *testing.B, f *r34Fixture) {
	b.Helper()
	gc, gs, err, _ := f.run(&f.sc)
	if err != nil {
		b.Fatalf("%s: %v", f.entry, err)
	}
	b.ReportMetric(float64(gc), "gascompute")
	b.ReportMetric(float64(gs), "gasstorage")
}

// ---- benchmarks

func BenchmarkR34Parse(b *testing.B) {
	for _, file := range r34Contracts {
		code := gtCode(r34T(), file)
		b.Run(file, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(code)))
			for i := 0; i < b.N; i++ {
				if _, _, err := ParseSmartContract(code); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkR34ReadSC(b *testing.B) {
	f := r34PoolFixture(r34T())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, found := ReadSC(&Tree_Wrapper{Tree: f.w.s.sc_tree, Entries: map[string][]byte{}}, f.w.data(f.scid), f.scid)
		if !found {
			b.Fatal("not found")
		}
	}
}

// ProveBlock: exec = pre-parsed contract; full = ReadSC + parse + exec (what a node does per SC_CALL tx)
func BenchmarkR34PoolProveBlock(b *testing.B) {
	f := r34PoolFixture(r34T())
	r34Check(b, f)
	b.Run("exec", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, _, err, _ := f.run(&f.sc); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("full", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, _, err, _ := f.run(nil); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("full_cold", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			r34ResetCaches() // R34 caches cold on every call: the first-call cost
			if _, _, err, _ := f.run(nil); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkR34AuditSettle32(b *testing.B) {
	for _, agree := range []bool{false, true} {
		f := r34AuditFixture(r34T(), 32, agree)
		r34Check(b, f)
		b.Run(fmt.Sprintf("agree=%v/exec", agree), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, _, err, _ := f.run(&f.sc); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("agree=%v/full", agree), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, _, err, _ := f.run(nil); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("agree=%v/full_cold", agree), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				r34ResetCaches()
				if _, _, err, _ := f.run(nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// a synthetic contract per builtin family, run through the interpreter (each loop body is 1 line + IF/LET)
var r34MicroCode = `Function Initialize() Uint64
10 STORE("seed", 5)
20 RETURN 0
End Function

Function Arith(n Uint64) Uint64
10 DIM i, x as Uint64
20 LET i = 0
30 IF i >= n THEN GOTO 70
40 LET x = (x + i * 3) / 2 + (i % 7) - (x & 255)
50 LET i = i + 1
60 GOTO 30
70 RETURN 0
End Function

Function Strs(n Uint64, s String) Uint64
10 DIM i as Uint64
15 DIM t as String
20 LET i = 0
30 IF i >= n THEN GOTO 70
40 LET t = HEX(SUBSTR(HEXDECODE(s), i, 8)) + ITOA(i)
50 LET i = i + 1
60 GOTO 30
70 RETURN 0
End Function

Function Store(n Uint64) Uint64
10 DIM i as Uint64
20 LET i = 0
30 IF i >= n THEN GOTO 70
40 STORE("k" + ITOA(i), LOAD("seed") + i)
50 LET i = i + 1
60 GOTO 30
70 RETURN 0
End Function
`

func r34MicroFixture(t *testing.T) (*gtWorld, crypto.Hash, SmartContract) {
	w := gtNew(t, "owner")
	w.at(100)
	scid, _, _, err := w.s.SCInstall(r34MicroCode, map[crypto.Hash]uint64{}, rpc.Arguments{}, w.addr["owner"], 0)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	sc, _, err := ParseSmartContract(r34MicroCode)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return w, scid, sc
}

func BenchmarkR34Micro(b *testing.B) {
	w, scid, sc := r34MicroFixture(r34T())
	hexs := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	cases := []struct {
		name  string
		entry string
		args  []rpc.Argument
	}{
		{"arith100", "Arith", []rpc.Argument{gtU("n", 100)}},
		{"strhex40", "Strs", []rpc.Argument{gtU("n", 40), gtS("s", hexs)}},
		{"store40", "Store", []rpc.Argument{gtU("n", 40)}},
	}
	for _, c := range cases {
		var blid crypto.Hash
		f := &r34Fixture{w: w, scid: scid, sc: sc, blid: blid, h: 101, entry: c.entry, sign: "owner", fee: 0, args: c.args}
		b.Run(c.name, func(b *testing.B) {
			r34Check(b, f)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, _, err, _ := f.run(&f.sc); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkR34Storage(b *testing.B) {
	st := &Shared_State{GasStoreLimit: 1 << 60}
	s := Initialize_TX_store()
	s.State = st
	s.DiskLoader = func(DataKey, *uint64) Variable { return Variable{Type: Uint64, ValueUint64: 7} }
	k := DataKey{Key: Variable{Type: String, ValueString: "a12_5_cr"}}
	v := Variable{Type: String, ValueString: "0123456789abcdef0123456789abcdef"}
	b.Run("store", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			s.Store(k, v)
		}
	})
	b.Run("load_hit", func(b *testing.B) {
		b.ReportAllocs()
		var found uint64
		for i := 0; i < b.N; i++ {
			s.Load(k, &found)
		}
	})
	k2 := DataKey{Key: Variable{Type: String, ValueString: "missing"}}
	b.Run("load_disk", func(b *testing.B) {
		b.ReportAllocs()
		var found uint64
		for i := 0; i < b.N; i++ {
			s.Load(k2, &found)
		}
	})
	b.Run("datakey_marshal", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = k.MarshalBinaryPanic()
		}
	})
}

func BenchmarkR34Gas(b *testing.B) {
	st := &Shared_State{GasComputeLimit: 1 << 62, GasComputeCheck: true}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		st.ConsumeGas(800)
	}
}

// the expression front end every LET/IF/RETURN/call line goes through on every execution
func BenchmarkR34ParseExpr(b *testing.B) {
	lines := []string{
		`HEX ( SUBSTR ( b , off + 16 , 16 ) )`,
		`LOAD ( q + "v" ) == 0`,
		`( x + i * 3 ) / 2 + ( i % 7 ) - ( x & 255 )`,
	}
	for k, l := range lines {
		b.Run(fmt.Sprint(k), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := parser.ParseExpr(replacer.Replace(l)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// DVM-P7: the builtin-name lookup key (func_table), memoised vs strings.ToLower, on an upper-case and a lower-case name
func BenchmarkR34Lower(b *testing.B) {
	for _, name := range []string{"STORE", "load", "SEND_DERO_TO_ADDRESS"} {
		b.Run("tolower/"+name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = strings.ToLower(name)
			}
		})
		b.Run("r34/"+name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = r34ToLower(name)
			}
		})
	}
}
