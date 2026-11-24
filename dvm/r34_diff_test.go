package dvm

// R34 dvm-perf differential tests (D-21: the R34 paths must be bit-identical to the pre-R34 paths).
// Every case runs under r34Legacy=true (the pre-R34 code: no caches, eager position strings, %T type tests, triple
// Locals lookups) and under the R34 paths twice (cold caches, then warm), and compares everything a node or a
// client can observe: compute gas, storage gas, success, the error text (when it carries no pointer), every data-tree
// write (key and value bytes) and every external transfer.
// DVM_R34_LEGACY=1 go test ./dvm runs the whole package on the legacy paths (TestMain), so the full R23-R33 suite is
// the second half of the differential.

import (
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/rpc"
)

func TestMain(m *testing.M) {
	if os.Getenv("DVM_R34_LEGACY") == "1" {
		r34Legacy = true
	}
	os.Exit(m.Run())
}

type r34Outcome struct {
	GC, GS  uint64
	OK      bool
	Err     string // the error text up to the stack trace, "" when it has a pointer in it
	Writes  []string
	Transfe []TransferExternal
}

func r34ErrText(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if i := strings.Index(s, " stack "); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "Stack trace"); i >= 0 {
		s = s[:i]
	}
	if strings.Contains(s, "0x") {
		return "<has pointer>"
	}
	return s
}

func r34Observe(gc, gs uint64, err error, wt *Tree_Wrapper) r34Outcome {
	o := r34Outcome{GC: gc, GS: gs, OK: err == nil, Err: r34ErrText(err), Transfe: wt.Transfere}
	for k, v := range wt.Entries {
		o.Writes = append(o.Writes, fmt.Sprintf("%x=%x", k, v))
	}
	sort.Strings(o.Writes)
	return o
}

// r34Both runs fn on the legacy paths and twice on the R34 paths and fails on any difference; it returns the warm R34 outcome.
func r34Both(t *testing.T, what string, fn func() r34Outcome) r34Outcome {
	t.Helper()
	saved := r34Legacy
	defer func() { r34Legacy = saved }()
	r34Legacy = true
	r34ResetCaches()
	old := fn()
	r34Legacy = false
	r34ResetCaches()
	cold := fn()
	warm := fn()
	if !reflect.DeepEqual(old, cold) || !reflect.DeepEqual(old, warm) {
		t.Fatalf("%s: legacy %+v\n cold %+v\n warm %+v", what, old, cold, warm)
	}
	return warm // equal to old and cold; the R34 (warm) outcome is the one recorded (DVM_R34_CORPUS_OUT)
}

// ---- parse: the gt contracts, the R31 fuzz seeds, and truncated / line-dropped variants of each

func r34ParseCorpus(t *testing.T) []string {
	var c []string
	for _, f := range r34Contracts {
		c = append(c, gtCode(t, f))
	}
	c = append(c, r31_parse_seeds...)
	c = append(c, r34MicroCode, r33ProofCode)
	base := append([]string{}, c...)
	rng := mrand.New(mrand.NewSource(34))
	for _, src := range base {
		for k := 0; k < 12 && len(src) > 0; k++ {
			c = append(c, src[:rng.Intn(len(src))]) // truncation: an error at a varying position
		}
		lines := strings.Split(src, "\n")
		for k := 0; k < 8 && len(lines) > 1; k++ {
			i := rng.Intn(len(lines))
			c = append(c, strings.Join(append(append([]string{}, lines[:i]...), lines[i+1:]...), "\n"))
		}
	}
	return c
}

func TestR34DiffParse(t *testing.T) {
	saved := r34Legacy
	defer func() { r34Legacy = saved }()
	corpus := r34ParseCorpus(t)
	nerr := 0
	for i, src := range corpus {
		r34Legacy = true
		sc0, pos0, err0 := ParseSmartContract(src)
		r34Legacy = false
		sc1, pos1, err1 := ParseSmartContract(src)
		if pos0 != pos1 || fmt.Sprint(err0) != fmt.Sprint(err1) || !reflect.DeepEqual(r34StripSC(sc0), r34StripSC(sc1)) {
			t.Fatalf("corpus %d: legacy (%q, %v) vs R34 (%q, %v)", i, pos0, err0, pos1, err1)
		}
		if err := r34CheckSideTable(sc1); err != nil { // DVM-P6/P8: lines[k] is Lines[LineNumbers[k]], one slot per line
			t.Fatalf("corpus %d: %v", i, err)
		}
		if err0 != nil {
			nerr++
		}
		// DVM-P2: a cached contract equals a fresh parse, cold and warm
		r34ResetCaches()
		for k := 0; k < 2; k++ {
			sc2, _, err2 := parseSCCached(src)
			if fmt.Sprint(err2) != fmt.Sprint(err0) || (err0 == nil && !reflect.DeepEqual(r34StripSC(sc0), r34StripSC(sc2))) {
				t.Fatalf("corpus %d: cached parse differs (%v)", i, err2)
			}
		}
	}
	t.Logf("%d sources (%d rejected) parse identically on both paths", len(corpus), nerr)
}

// ---- execution: the real gt contracts

func r34ExecOutcome(f *r34Fixture) r34Outcome {
	gc, gs, err, wt := f.run(nil) // nil: ReadSC + parse, the node's path
	return r34Observe(gc, gs, err, wt)
}

func TestR34DiffPoolProveBlock(t *testing.T) {
	f := r34PoolFixture(t)
	o := r34Both(t, "ProveBlock", func() r34Outcome { return r34ExecOutcome(f) })
	if !o.OK || len(o.Transfe) != 1 {
		t.Fatalf("ProveBlock: %+v", o)
	}
	// refused variants: tampered byte, wrong tx count, future height
	hx := f.args[1].Value.(string)
	tam := []byte(hx)
	tam[len(tam)/2] ^= 1
	for _, v := range [][]rpc.Argument{
		{f.args[0], gtS("hx", string(tam)), f.args[2]},
		{f.args[0], f.args[1], gtU("ntx", f.args[2].Value.(uint64)+1)},
		{gtU("h", f.h+5), f.args[1], f.args[2]},
		{f.args[0], gtS("hx", hx[:len(hx)-2]), f.args[2]},
	} {
		g := *f
		g.args = v
		o := r34Both(t, "ProveBlock variant", func() r34Outcome { return r34ExecOutcome(&g) })
		if o.OK {
			t.Fatalf("variant accepted: %+v", v)
		}
	}
	t.Logf("ProveBlock gas compute %d storage %d, %d writes", o.GC, o.GS, len(o.Writes))
}

func TestR34DiffAuditSettle(t *testing.T) {
	for _, n := range []int{1, 5, 32} {
		for _, agree := range []bool{false, true} {
			f := r34AuditFixture(t, n, agree)
			o := r34Both(t, fmt.Sprintf("Settle n=%d agree=%v", n, agree), func() r34Outcome { return r34ExecOutcome(f) })
			if !o.OK {
				t.Fatalf("Settle n=%d: %+v", n, o)
			}
			t.Logf("Settle n=%d agree=%v gas compute %d storage %d, %d writes", n, agree, o.GC, o.GS, len(o.Writes))
		}
	}
}

func TestR34DiffMicro(t *testing.T) {
	w, scid, _ := r34MicroFixture(t)
	hexs := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	for _, c := range []struct {
		entry string
		args  []rpc.Argument
	}{
		{"Arith", []rpc.Argument{gtU("n", 100)}},
		{"Arith", []rpc.Argument{gtU("n", 600)}}, // over the 2000-line limit: a panic on both paths
		{"Strs", []rpc.Argument{gtU("n", 30), gtS("s", hexs)}},
		{"Strs", []rpc.Argument{gtU("n", 3), gtS("s", "zz")}}, // HEXDECODE of non-hex
		{"Store", []rpc.Argument{gtU("n", 40)}},
		{"Store", []rpc.Argument{gtU("n", 400)}},
	} {
		f := &r34Fixture{w: w, scid: scid, h: 101, entry: c.entry, sign: "owner", args: c.args}
		r34Both(t, c.entry, func() r34Outcome { return r34ExecOutcome(f) })
	}
}

// ---- random expressions: mixed-type operands exercise every evalBinaryExpr branch (DVM-P4) incl. its panics

func r34RandExpr(rng *mrand.Rand, d int) string {
	leaves := []string{"x", "y", "s", "t", "0", "1", "7", "18446744073709551615", `"a"`, `""`, `"zz9"`, "ITOA(x)", "STRLEN(s)",
		"HEX(s)", "SUBSTR(s, 1, 2)", "BLOCK_HEIGHT()", "f(x)", "g()", "h()", "LOAD(\"seed\")", "EXISTS(\"nope\")", "!x", "!s", "^y"}
	if d <= 0 || rng.Intn(4) == 0 {
		return leaves[rng.Intn(len(leaves))]
	}
	ops := []string{"+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", "==", "!=", "<", ">", "<=", ">=", "&&", "||"}
	l, r := r34RandExpr(rng, d-1), r34RandExpr(rng, d-1)
	if rng.Intn(3) == 0 {
		return "(" + l + " " + ops[rng.Intn(len(ops))] + " " + r + ")"
	}
	return l + " " + ops[rng.Intn(len(ops))] + " " + r
}

// typed generators: mostly well-typed programs, so the success paths (string+uint64 append, every uint64 op,
// string ==/!=/+) are covered as well as the revert paths.
// LET does not run the token re-joiner (dvm.go interpret_LET passes strings.Join(line[2:]) to the parser without
// `replacer`, unlike IF/RETURN/call lines), so a two-character operator ("==" is scanned as "= =") cannot parse in a
// LET line on mainnet: r34Let keeps LET expressions to one-character operators.
var r34Let = false

func r34RandU(rng *mrand.Rand, d int) string {
	leaves := []string{"x", "y", "0", "1", "7", "64", "18446744073709551615", "STRLEN(s)", "BLOCK_HEIGHT()", "f(x)",
		"LOAD(\"seed\")", "EXISTS(\"nope\")", "!x", "^y", "MIN(x, y)", "MAX(x, 3)", "ATOI(ITOA(x))"}
	if d <= 0 || rng.Intn(4) == 0 {
		return leaves[rng.Intn(len(leaves))]
	}
	ops := []string{"+", "-", "*", "%", "&", "|", "^", "<<", ">>", "==", "!=", "<", ">", "<=", ">=", "&&", "||", "/"}
	if r34Let {
		ops = []string{"+", "-", "*", "%", "&", "|", "^", "<", ">", "/"}
	}
	op := ops[rng.Intn(len(ops))]
	r := r34RandU(rng, d-1)
	if op == "/" || op == "%" {
		r = "(" + r + " | 1)" // no division by zero on the typed path
	}
	if !r34Let && rng.Intn(5) == 0 {
		return "(" + r34RandS(rng, d-1) + " == " + r34RandS(rng, d-1) + ")"
	}
	return "(" + r34RandU(rng, d-1) + " " + op + " " + r + ")"
}

func r34RandS(rng *mrand.Rand, d int) string {
	leaves := []string{"s", "t", `"a"`, `""`, `"zz9"`, "ITOA(x)", "HEX(s)", "SUBSTR(s, 1, 2)", "g()", "HEXDECODE(\"6162\")",
		"SHA256(s)", "HEX(SHA3256(t))"}
	if d <= 0 || rng.Intn(3) == 0 {
		return leaves[rng.Intn(len(leaves))]
	}
	if rng.Intn(2) == 0 {
		return "(" + r34RandS(rng, d-1) + " + " + r34RandU(rng, d-1) + ")" // string + uint64 append
	}
	return "(" + r34RandS(rng, d-1) + " + " + r34RandS(rng, d-1) + ")"
}

func TestR34DiffRandomExpressions(t *testing.T) {
	w, scid, _ := r34MicroFixture(t)
	rng := mrand.New(mrand.NewSource(3434))
	var ok, failed, distinct int
	for k := 0; k < 1500; k++ {
		e1, e2, e3 := r34RandExpr(rng, 3), r34RandExpr(rng, 3), r34RandExpr(rng, 2)
		if k%3 != 0 {
			r34Let = true
			e1, e2 = r34RandU(rng, 3), r34RandS(rng, 3)
			r34Let = false
			e3 = r34RandU(rng, 2)
		}
		code := fmt.Sprintf(`Function Initialize() Uint64
10 RETURN 0
End Function

Function f(a Uint64) Uint64
10 RETURN a * 3 + 1
End Function

Function g() String
10 RETURN "g"
End Function

Function h()
10 RETURN
End Function

Function Run(x Uint64, s String) Uint64
10 DIM y, r as Uint64
20 DIM t, u as String
30 LET y = x + 5
40 LET t = s + "q"
50 LET r = %s
60 LET u = %s
70 IF %s THEN GOTO 90
80 STORE("b", 0)
90 STORE("r", r)
100 STORE("u", u)
110 RETURN 0
End Function
`, e1, e2, e3)
		sc, _, err := ParseSmartContract(code)
		if err != nil {
			t.Fatalf("parse %d: %v", k, err)
		}
		f := &r34Fixture{w: w, scid: scid, sc: sc, h: 101, entry: "Run", sign: "owner",
			args: []rpc.Argument{gtU("x", uint64(rng.Intn(1000))), gtS("s", "ab01")}}
		o := r34Both(t, fmt.Sprintf("expr %d [%s] [%s] [%s]", k, e1, e2, e3), func() r34Outcome {
			gc, gs, err, wt := f.run(&f.sc)
			return r34Observe(gc, gs, err, wt)
		})
		if o.OK {
			ok++
		} else {
			failed++
		}
		if o.Err != "<has pointer>" {
			distinct++
		}
	}
	t.Logf("1500 random programs: %d succeed, %d revert, %d with a comparable error text; all identical on both paths", ok, failed, distinct)
	_ = crypto.ZEROHASH
}

// the caches under concurrent use (block execution and GetGasEstimate share them); run with -race
func TestR34CacheConcurrent(t *testing.T) {
	saved := r34Legacy
	defer func() { r34Legacy = saved }()
	r34Legacy = false
	r34ResetCaches()
	srcs := []string{}
	for _, f := range r34Contracts {
		srcs = append(srcs, gtCode(t, f))
	}
	want := make([]SmartContract, len(srcs))
	for i, s := range srcs {
		want[i], _, _ = ParseSmartContract(s)
	}
	exprs := []string{`HEX ( SUBSTR ( b , off + 16 , 16 ) )`, `LOAD ( q + "v" ) == 0`, `x + 1`, `( (`}
	done := make(chan string, 16)
	for g := 0; g < 16; g++ {
		go func(g int) {
			for k := 0; k < 200; k++ {
				i := (g + k) % len(srcs)
				sc, _, err := parseSCCached(srcs[i])
				if err != nil || len(sc.Functions) != len(want[i].Functions) {
					done <- fmt.Sprintf("contract %d: %v", i, err)
					return
				}
				e := exprs[(g+k)%len(exprs)]
				if _, err := parseExprCached(e); (err != nil) != (e == `( (`) {
					done <- fmt.Sprintf("expr %q: %v", e, err)
					return
				}
				if k%50 == 0 {
					r34ResetCaches()
				}
			}
			done <- ""
		}(g)
	}
	for g := 0; g < 16; g++ {
		if s := <-done; s != "" {
			t.Fatal(s)
		}
	}
	for i, s := range srcs {
		sc, _, _ := parseSCCached(s)
		if !reflect.DeepEqual(r34StripSC(sc), r34StripSC(want[i])) {
			t.Fatalf("contract %d: cached value changed under concurrency", i)
		}
	}
}

// ---- DVM-P6..P9 targeted cases: every line class, mixed-case keywords and builtin names (P7, P8), empty lines,
// GOTO / IF THEN / IF ELSE targets that exist and that do not, falling through empty lines and off the end (a jump
// TO an empty line is not exercised: both paths loop in incrementIP forever, see DVM-S1 in the R34 report), recursion, internal calls with
// uint64 and string arguments and with duplicate parameter names in both orders (P9), the "value" parameter.

var r34EdgeCode = `Function Initialize() Uint64
10 STORE("seed", 5)
20 RETURN 0
End Function

Function dup1(a Uint64, a String) String
10 RETURN a
End Function

Function dup2(a String, a Uint64) Uint64
10 RETURN a
End Function

Function dupu(a Uint64, a Uint64) Uint64
10 RETURN a + 1
End Function

Function sq(x Uint64, s String) String
10 RETURN s + ITOA(x * x)
End Function

Function rec(n Uint64) Uint64
10 IF n == 0 THEN GOTO 30
20 RETURN 1 + rec(n - 1)
30 RETURN 0
End Function

Function Classes(n Uint64, s String) Uint64
10 dim i, x as Uint64
20 Dim t as String
30 let i = 0
40
50 If i >= n Then Goto 90 Else Goto 60
60 LeT x = x + rec(3) + rec(1) + rec(0) + Strlen(Hex(s))
70 Let t = sq(i, s) + sq(i + 1, "") + iToA(x)
75 print "x %d" x
80 lEt i = i + 1
85 goto 50
90 sToRe("t", t)
100 Store("x", x)
110 STORE("lo", Strlen(t) + strlen(s))
120 return 0
End Function

Function Dup(n Uint64, s String) Uint64
10 STORE("d1", dup1(n, s))
20 STORE("d2", dup2(s, n))
40 STORE("d4", dupu(n, n + 1))
50 RETURN 0
End Function

Function Dup3(n Uint64) Uint64
30 STORE("d3", dup1(n * 2 + 18446744073709551600, ""))
50 RETURN 0
End Function

Function Dup2s(n Uint64) Uint64
10 STORE("d5", dup2("x", n))
20 RETURN 0
End Function

Function Value(value Uint64, n Uint64) Uint64
10 STORE("v", value + n)
20 RETURN value
End Function

Function Jump(n Uint64) Uint64
10 IF n == 1 THEN GOTO 999
20 IF n == 2 THEN GOTO 30 ELSE GOTO 998
30 LET n = n + 0
40
50
60 IF n == 5 THEN GOTO 30
End Function

Function Off(n Uint64) Uint64
10 STORE("off", n)
End Function

Function Notcall(n Uint64) Uint64
10 n + 1
20 RETURN 0
End Function

Function Badif(n Uint64) Uint64
10 IF "a" THEN GOTO 20
20 RETURN 0
End Function

Function Unk(n Uint64) Uint64
5 IF n == 2 THEN GOTO 10
7 RETURN Rec(1)
10 NOPE(1)
20 RETURN 0
End Function
`

func TestR34DiffEdges(t *testing.T) {
	w := gtNew(t, "owner")
	w.at(100)
	scid, _, _, err := w.s.SCInstall(r34EdgeCode, map[crypto.Hash]uint64{}, rpc.Arguments{}, w.addr["owner"], 0)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	cases := []struct {
		entry string
		args  []rpc.Argument
		ok    bool
	}{
		{"Classes", []rpc.Argument{gtU("n", 4), gtS("s", "ab")}, true},
		{"Classes", []rpc.Argument{gtU("n", 0), gtS("s", "")}, true},
		{"Classes", []rpc.Argument{gtU("n", 300), gtS("s", "ab")}, false}, // the 2000-line limit
		{"Dup", []rpc.Argument{gtU("n", 7), gtS("s", "q")}, false},        // dup2(s, n): a String "q" for the Uint64 a
		{"Dup", []rpc.Argument{gtU("n", 0), gtS("s", "5")}, true},
		{"Dup2s", []rpc.Argument{gtU("n", 12345)}, true},
		{"Dup3", []rpc.Argument{gtU("n", 9)}, false}, // dup1(u, ""): the String "" reaches the Uint64 a
		{"Value", []rpc.Argument{gtU("value", 999), gtU("n", 3)}, true},
		{"Jump", []rpc.Argument{gtU("n", 1)}, false}, // GOTO to a missing line
		{"Jump", []rpc.Argument{gtU("n", 3)}, false}, // ELSE GOTO to a missing line
		{"Jump", []rpc.Argument{gtU("n", 2)}, false}, // falls through empty lines off the end
		{"Jump", []rpc.Argument{gtU("n", 0)}, false},
		{"Off", []rpc.Argument{gtU("n", 1)}, false}, // no RETURN: no lines after the last
		{"Notcall", []rpc.Argument{gtU("n", 1)}, false},
		{"Badif", []rpc.Argument{gtU("n", 1)}, false},
		{"Unk", []rpc.Argument{gtU("n", 1)}, false},
		{"Nope", []rpc.Argument{gtU("n", 1)}, false},
	}
	for _, c := range cases {
		for _, fee := range []uint64{0, 30, 110} { // 30: storage gas runs out on SCDATA; 110: on a STORE
			f := &r34Fixture{w: w, scid: scid, h: 101, entry: c.entry, sign: "owner", fee: fee, args: c.args}
			o := r34Both(t, fmt.Sprintf("%s %v fee %d", c.entry, c.args, fee), func() r34Outcome { return r34ExecOutcome(f) })
			if fee == 0 && o.OK != c.ok {
				t.Fatalf("%s %v: ok=%v want %v (%s)", c.entry, c.args, o.OK, c.ok, o.Err)
			}
			t.Logf("%-8s %-24v fee %2d ok=%-5v gas %8d/%4d writes %d err %.70q", c.entry, c.args, fee, o.OK, o.GC, o.GS, len(o.Writes), o.Err)
		}
	}
}

// ---- the corpus runner: every .bas in the repository (current and gametheory/contracts/r33/), the R31 fuzz seeds,
// the Go fuzz cache corpora of FuzzR31ParseSmartContract / FuzzR31ExecuteUnderGasLimit (DVM_R34_FUZZ_DIR), and the
// mainnet contract sources read with DERO.GetSC (DVM_R34_MAINNET_DIR, *.bas; not committed). For every source:
// parse on both paths; install it (Initialize / InitializePrivate run); then call every function whose name starts
// with an upper-case letter with 5 argument sets x 2 signers x 2 deposits x 2 storage-gas budgets, on fresh wrappers
// over the installed state. Each call runs on the legacy paths, then cold and warm on the R34 paths (r34Both).
// DVM_R34_CORPUS_OUT=<file> writes every outcome as JSON lines, so the same test built from the pre-R34 tree (the
// shim in the run recipe) can be compared byte for byte with the R34 build: the old interpreter itself, not only
// the r34Legacy switch. Recipe (R34: 10,608 records, byte-identical, sha256 d2b68d7ac4e407d8...):
//   git worktree add /tmp/base <pre-R34 commit>; cp dvm/r34_diff_test.go dvm/r34_bench_test.go /tmp/base/dvm/
//   add /tmp/base/dvm/r34_shim_test.go: var r34Legacy bool; func r34ResetCaches() {}; parseSCCached = ParseSmartContract;
//     parseExprCached = parser.ParseExpr; r34StripSC(sc) = sc; r34CheckSideTable(sc) = nil
//   run TestR34DiffCorpus in both trees with the same DVM_R34_FUZZ_DIR / DVM_R34_MAINNET_DIR and DVM_R34_CORPUS_OUT,
//   then cmp the two files.

type r34Src struct{ name, code string }

func r34ReadFuzzDir(t *testing.T, dir string) (parse []string, exec [][3]string) {
	for _, target := range []string{"FuzzR31ParseSmartContract", "FuzzR31ExecuteUnderGasLimit"} {
		ents, _ := os.ReadDir(dir + "/" + target)
		names := []string{}
		for _, e := range ents {
			names = append(names, e.Name())
		}
		sort.Strings(names)
		for _, n := range names {
			b, err := os.ReadFile(dir + "/" + target + "/" + n)
			if err != nil {
				continue
			}
			var vals []string
			for _, ln := range strings.Split(string(b), "\n")[1:] {
				ln = strings.TrimSpace(ln)
				if strings.HasPrefix(ln, "string(") && strings.HasSuffix(ln, ")") {
					if u, err := strconv.Unquote(ln[7 : len(ln)-1]); err == nil {
						vals = append(vals, u)
					}
				} else if strings.HasPrefix(ln, "uint64(") && strings.HasSuffix(ln, ")") {
					vals = append(vals, ln[7:len(ln)-1])
				}
			}
			if target == "FuzzR31ParseSmartContract" && len(vals) == 1 {
				parse = append(parse, vals[0])
			} else if len(vals) == 3 {
				exec = append(exec, [3]string{vals[0], vals[1], vals[2]})
			}
		}
	}
	return
}

func r34CorpusSources(t *testing.T) (srcs []r34Src, fuzzExec [][3]string) {
	var files []string
	filepath.WalkDir("..", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && (d.Name() == "vendor" || d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(p, ".bas") && d.Type().IsRegular() {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err == nil {
			srcs = append(srcs, r34Src{"repo:" + strings.TrimPrefix(p, "../"), string(b)})
		}
	}
	for i, s := range r31_parse_seeds {
		srcs = append(srcs, r34Src{fmt.Sprintf("r31seed:%d", i), s})
	}
	srcs = append(srcs, r34Src{"r34:micro", r34MicroCode}, r34Src{"r33:proof", r33ProofCode}, r34Src{"r34:edges", r34EdgeCode})
	if dir := os.Getenv("DVM_R34_FUZZ_DIR"); dir != "" {
		parse, exec := r34ReadFuzzDir(t, dir)
		for i, s := range parse {
			srcs = append(srcs, r34Src{fmt.Sprintf("fuzzcache:parse:%d", i), s})
		}
		fuzzExec = exec
	}
	if dir := os.Getenv("DVM_R34_MAINNET_DIR"); dir != "" {
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".bas") {
				if b, err := os.ReadFile(dir + "/" + e.Name()); err == nil {
					srcs = append(srcs, r34Src{"mainnet:" + e.Name(), string(b)})
				}
			}
		}
	}
	return
}

// the FuzzR31ExecuteUnderGasLimit contract (r31_fuzz_test.go), for its cached inputs
const r34FuzzExecCode = `
Function Initialize() Uint64
10 RETURN 0
End Function

Function Go(s String, n Uint64) Uint64
10 DIM i as Uint64
20 STORE("len", STRLEN(s))
30 STORE("s", s)
40 IF n == 0 THEN GOTO 100
50 LET i = i + 1
60 IF i < n THEN GOTO 50
100 STORE("h", HEX(SHA256(s)))
110 IF STRLEN(s) > 3 THEN GOTO 130
120 RETURN 0
130 STORE("sub", SUBSTR(s, 1, 2))
140 RETURN n % 3
End Function
`

type r34Install struct {
	GC, GS uint64
	Err    string
}

// r34InstallBoth installs code in a fresh world on the legacy paths and on the R34 paths and compares the install
// outcome; it returns the R34 world (the installed states are equal when the outcomes and every later call are).
func r34InstallBoth(t *testing.T, name, code string) (*gtWorld, crypto.Hash, r34Install, bool) {
	saved := r34Legacy
	defer func() { r34Legacy = saved }()
	var outs [2]r34Install
	var w *gtWorld
	var scid crypto.Hash
	for k, legacy := range []bool{true, false} {
		r34Legacy = legacy
		r34ResetCaches()
		w = gtNew(t, "owner", "other")
		w.at(100)
		savedRand := globals.Global_Random // SCInstall draws the SCID and BLID from it: the same SCID on both paths
		globals.Global_Random = mrand.New(mrand.NewSource(int64(len(code)) + 34))
		id, gc, gs, err := w.s.SCInstall(code, map[crypto.Hash]uint64{}, rpc.Arguments{}, w.addr["owner"], 0)
		globals.Global_Random = savedRand
		outs[k] = r34Install{gc, gs, r34ErrText(err)}
		scid = id
	}
	if outs[0] != outs[1] || (outs[1].Err == "" && w.s.sc_tree == nil) {
		t.Fatalf("%s: install differs: legacy %+v R34 %+v", name, outs[0], outs[1])
	}
	return w, scid, outs[1], outs[1].Err == ""
}

func r34ArgSets(fn Function, k int, rng *mrand.Rand, owner string) []rpc.Argument {
	us := []uint64{0, 1, 7, 1 << 63}
	ss := []string{"", "a", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", owner}
	var a []rpc.Argument
	for j, p := range fn.Params {
		switch p.Type {
		case Uint64:
			v := us[(k+j)%len(us)]
			if k == 4 {
				v = uint64(rng.Int63n(1000))
			}
			a = append(a, gtU(p.Name, v))
		case String:
			v := ss[(k+j)%len(ss)]
			if k == 4 {
				v = fmt.Sprintf("%x", rng.Int63())
			}
			a = append(a, gtS(p.Name, v))
		}
	}
	return a
}

func TestR34DiffCorpus(t *testing.T) {
	srcs, fuzzExec := r34CorpusSources(t)
	var out *os.File
	if p := os.Getenv("DVM_R34_CORPUS_OUT"); p != "" {
		var err error
		if out, err = os.Create(p); err != nil {
			t.Fatal(err)
		}
		defer out.Close()
	}
	emit := func(rec map[string]interface{}) {
		if out != nil {
			b, _ := json.Marshal(rec)
			out.Write(append(b, '\n'))
		}
	}
	var nparse, nrej, ninst, ncalls, nok int
	for _, src := range srcs {
		saved := r34Legacy
		r34Legacy = true
		sc0, pos0, err0 := ParseSmartContract(src.code)
		r34Legacy = false
		sc1, pos1, err1 := ParseSmartContract(src.code)
		var sideErr error
		if err1 == nil {
			sideErr = r34CheckSideTable(sc1) // DVM-P6/P8 invariant, checked on the R34 paths
		}
		r34Legacy = saved
		if pos0 != pos1 || fmt.Sprint(err0) != fmt.Sprint(err1) || !reflect.DeepEqual(r34StripSC(sc0), r34StripSC(sc1)) {
			t.Fatalf("%s: parse differs", src.name)
		}
		nparse++
		emit(map[string]interface{}{"src": src.name, "parse_pos": pos0, "parse_err": fmt.Sprint(err0)})
		if err0 != nil {
			nrej++
			continue
		}
		if sideErr != nil {
			t.Fatalf("%s: %v", src.name, sideErr)
		}
		w, scid, inst, ok := r34InstallBoth(t, src.name, src.code)
		emit(map[string]interface{}{"src": src.name, "install": inst})
		if !ok {
			continue
		}
		ninst++
		var names []string
		for n := range sc0.Functions {
			if r := n[0]; r >= 'A' && r <= 'Z' {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		rng := mrand.New(mrand.NewSource(int64(len(src.code))))
		owner := w.addr["owner"].String()
		for _, n := range names {
			for k := 0; k < 5; k++ {
				args := r34ArgSets(sc0.Functions[n], k, rng, owner)
				for _, signer := range []string{"owner", "other"} {
					for _, dep := range []uint64{0, 5000} {
						for _, fee := range []uint64{0, 150} { // 150: SCDATA fits, a later STORE may not
							o := r34Both(t, fmt.Sprintf("%s %s k=%d %s dep=%d fee=%d", src.name, n, k, signer, dep, fee), func() r34Outcome {
								gc, gs, err, wt := r34ExecIn(w, scid, n, signer, dep, fee, args...)
								return r34Observe(gc, gs, err, wt)
							})
							ncalls++
							if o.OK {
								nok++
							}
							emit(map[string]interface{}{"src": src.name, "entry": n, "k": k, "signer": signer, "dep": dep, "fee": fee, "o": o})
						}
					}
				}
			}
		}
	}
	// the cached FuzzR31ExecuteUnderGasLimit inputs
	if len(fuzzExec) > 0 {
		w, scid, _, ok := r34InstallBoth(t, "fuzzcache:exec", r34FuzzExecCode)
		if !ok {
			t.Fatal("fuzz exec contract does not install")
		}
		for i, in := range fuzzExec {
			n, _ := strconv.ParseUint(in[1], 10, 64)
			fee, _ := strconv.ParseUint(in[2], 10, 64)
			if len(in[0]) > 1<<16 {
				continue
			}
			o := r34Both(t, fmt.Sprintf("fuzzcache:exec %d", i), func() r34Outcome {
				gc, gs, err, wt := r34ExecIn(w, scid, "Go", "owner", 0, fee%(1<<20), gtS("s", in[0]), gtU("n", n))
				return r34Observe(gc, gs, err, wt)
			})
			ncalls++
			if o.OK {
				nok++
			}
			emit(map[string]interface{}{"src": "fuzzcache:exec", "i": i, "o": o})
		}
	}
	t.Logf("corpus: %d sources parsed identically (%d rejected), %d installed identically, %d calls identical on both paths (%d succeed, %d revert); %d cached fuzz exec inputs",
		nparse, nrej, ninst, ncalls, nok, ncalls-nok, len(fuzzExec))
}

// r34ExecIn is r34Exec with a DERO deposit: one call on fresh wrappers over the installed state (nothing committed),
// the stored code re-read and re-parsed as blockchain/transaction_execute.go does for an SC_CALL.
func r34ExecIn(w *gtWorld, scid crypto.Hash, entry, signer string, deposit, fee uint64, args ...rpc.Argument) (uint64, uint64, error, *Tree_Wrapper) {
	a := append(rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
		{Name: rpc.SCID, DataType: rpc.DataHash, Value: scid}, {Name: "entrypoint", DataType: rpc.DataString, Value: entry}}, args...)
	w_sc_tree := &Tree_Wrapper{Tree: w.s.sc_tree, Entries: map[string][]byte{}}
	w_sc_data_tree := Wrapped_tree(w.s.cache, w.s.ss, scid)
	balance, parsed, _ := ReadSC(w_sc_tree, w_sc_data_tree, scid)
	var signer33 [33]byte
	if ad := w.addr[signer]; ad != nil {
		copy(signer33[:], ad.Compressed())
	}
	var blid, txid crypto.Hash
	blid[0], txid[0] = 0x34, 0x43
	in := map[crypto.Hash]uint64{}
	if deposit > 0 {
		in[crypto.ZEROHASH] = deposit
	}
	gc, gs, err := Execute_sc_function(w_sc_tree, w_sc_data_tree, scid, 101, 101, 0, blid, txid, parsed, entry, 1, balance, signer33, in, a, fee, true)
	return gc, gs, err, w_sc_data_tree
}
