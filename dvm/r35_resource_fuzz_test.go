package dvm_test

// R35 B349 / R35-P7 (finding DVM35-06): a resource-bound fuzzer for the DVM. Test-only (dvm/ non-test files are
// unchanged, D-21). A grammar-aware generator writes DVM-BASIC programs whose lines jump forwards and backwards,
// to empty, comment-only and REM-truncated lines (DVM-S1 sources are INCLUDED, not skipped), and nest the string
// builtins (HEX, HEXDECODE, SUBSTR, SHA256, ITOA, ADD, MAPSTORE/MAPGET). Every program runs in its OWN child process
// (this test binary re-executed) under a wall-clock limit and a heap watchdog, so a hang or a blow-up cannot take the
// test process with it, and each run is classified:
//
//	terminated  the call returned (ok or an error)
//	hung        the child passed the wall limit and was killed
//	amplified   the child's heap passed the cap (the watchdog exits it with code 3)
//	crashed     any other exit
//
// A hung or amplified run must carry a static class from glue/dvmscreen (DVM-S1 for a hang; a HEX chain for an
// amplification or a slow run); one that does not is UNCLASSIFIED and fails the test: a new resource-bound defect.
//
//	nice -n 15 go test ./dvm/ -run TestR35ResourceFuzz -count=1 -v
//	DERO_R35_DVMFUZZ_N=<programs> DERO_R35_DVMFUZZ_SEED=<n> DERO_R35_DVMFUZZ_OUT=<file.json>  (optional)

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/bn256"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/glue/dvmscreen"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/graviton"
)

const (
	r35fChildEnv = "DERO_R35_DVMFUZZ_CHILD" // the program file a child runs
	r35fHeapCap  = 256 << 20                // child heap watchdog
	r35fWall     = 3 * time.Second          // child wall limit
	r35fAmpCode  = 3
)

// ---- generator

type r35gen struct {
	r     *rand.Rand
	lines []uint64
}

func (g *r35gen) target() uint64 { return g.lines[g.r.Intn(len(g.lines))] }

func (g *r35gen) sexpr(d int) string {
	if d <= 0 {
		switch g.r.Intn(4) {
		case 0:
			return `"ab"`
		case 1:
			return "t"
		}
		return "s"
	}
	switch g.r.Intn(10) {
	case 0, 1, 2:
		return "HEX(" + g.sexpr(d-1) + ")"
	case 3:
		return "HEXDECODE(" + g.sexpr(d-1) + ")"
	case 4:
		return "SUBSTR(" + g.sexpr(d-1) + ", 0, 4)"
	case 5:
		return "SHA256(" + g.sexpr(d-1) + ")"
	case 6:
		return g.sexpr(d-1) + ` + "a"`
	case 7:
		return "ITOA(n)"
	case 8:
		return `MAPGET("k")`
	}
	return g.sexpr(d - 1)
}

func (g *r35gen) program() string {
	n := 4 + g.r.Intn(9)
	g.lines = nil
	for i := 0; i < n; i++ {
		g.lines = append(g.lines, uint64(40+10*i))
	}
	b := &strings.Builder{}
	b.WriteString("Function Initialize() Uint64\n10 DIM s, t as String\n20 DIM n as Uint64\n30 LET s = \"x\"\n")
	for i, ln := range g.lines {
		if i == len(g.lines)-1 {
			fmt.Fprintf(b, "%d RETURN 0\n", ln)
			break
		}
		switch g.r.Intn(12) {
		case 0, 1, 2:
			v := "s"
			if g.r.Intn(3) == 0 {
				v = "t"
			}
			fmt.Fprintf(b, "%d LET %s = %s\n", ln, v, g.sexpr(1+g.r.Intn(3)))
		case 3:
			fmt.Fprintf(b, "%d LET n = n + 1\n", ln)
		case 4:
			fmt.Fprintf(b, "%d IF n < %d THEN GOTO %d\n", ln, g.r.Intn(50), g.target())
		case 5:
			fmt.Fprintf(b, "%d IF STRLEN(s) > %d THEN GOTO %d ELSE GOTO %d\n", ln, g.r.Intn(64), g.target(), g.target())
		case 6:
			fmt.Fprintf(b, "%d GOTO %d\n", ln, g.target())
		case 7:
			fmt.Fprintf(b, "%d\n", ln) // empty line
		case 8:
			fmt.Fprintf(b, "%d // note\n", ln) // comment-only: parsed empty
		case 9:
			fmt.Fprintf(b, "%d REMARK x\n", ln) // REM-prefixed first token: parsed empty
		case 10:
			fmt.Fprintf(b, "%d MAPSTORE(\"k\", %s)\n", ln, g.sexpr(1))
		default:
			fmt.Fprintf(b, "%d LET s = s + \"a\"\n", ln)
		}
	}
	b.WriteString("End Function\n")
	return b.String()
}

// r35Seeds are fixed sources that must terminate, run on every fuzz run before the generated ones. R35 (no exploit
// content for the DVM consensus-class items): the seeds of the hazard classes (DVM-S1 jumps, the HEX loop) are NOT in
// the tree; DERO_R35_DVMFUZZ_SEEDS names a private JSON file {"seeds": [{"class", "src", "want"}]} that adds them
// (and their expected outcome) in front. Without it the generated programs still cover every class.
var r35Seeds = []string{
	"Function Initialize() Uint64\n10 DIM n as Uint64\n20 LET n = n + 1\n30 GOTO 20\nEnd Function\n", // line limit
	"Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n",                                      // trivial
}

// r35PrivateSeeds reads DERO_R35_DVMFUZZ_SEEDS (sources and wanted outcomes); none when unset.
func r35PrivateSeeds(t *testing.T) (src, want []string) {
	p := os.Getenv("DERO_R35_DVMFUZZ_SEEDS")
	if p == "" {
		return nil, nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("DERO_R35_DVMFUZZ_SEEDS: %v", err)
	}
	var f struct {
		Seeds []struct{ Class, Src, Want string }
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("DERO_R35_DVMFUZZ_SEEDS: %v", err)
	}
	for _, s := range f.Seeds {
		src, want = append(src, s.Src), append(want, s.Want)
	}
	return
}

// ---- child

var (
	r35fSCID   = crypto.Hash{0x35, 0xf0}
	r35fSigner = func() (s [33]byte) {
		copy(s[:], new(bn256.G1).ScalarMult(crypto.G, big.NewInt(35)).EncodeCompressed())
		return
	}()
)

func r35ChildRun(src string) string {
	sc, _, err := dvm.ParseSmartContract(src)
	if err != nil {
		return "parse_error"
	}
	store, _ := graviton.NewMemStore()
	ss, _ := store.LoadSnapshot(0)
	sct, _ := ss.GetTree(config.SC_META)
	data := dvm.Wrapped_tree(map[crypto.Hash]*graviton.Tree{}, ss, r35fSCID)
	_, _, err = dvm.Execute_sc_function(&dvm.Tree_Wrapper{Tree: sct, Entries: map[string][]byte{}}, data, r35fSCID, 100, 100, 0,
		crypto.Hash{0x35, 0xb1}, crypto.Hash{0x35, 0x7d}, sc, "Initialize", 1, 0, r35fSigner, map[crypto.Hash]uint64{}, rpc.Arguments{}, 1000000, true)
	if err != nil {
		e := err.Error()
		if i := strings.IndexAny(e, "\n("); i > 0 {
			e = e[:i]
		}
		if len(e) > 60 {
			e = e[:60]
		}
		return "error: " + strings.TrimSpace(e)
	}
	return "ok"
}

// TestR35ResourceFuzzChild is the child side; it runs only when the parent sets the program file.
func TestR35ResourceFuzzChild(t *testing.T) {
	path := os.Getenv(r35fChildEnv)
	if path == "" {
		t.Skip("child of TestR35ResourceFuzz only")
	}
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	go func() { // heap watchdog
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > r35fHeapCap {
				fmt.Printf("R35FUZZ amplified heap=%d\n", m.HeapAlloc)
				os.Exit(r35fAmpCode)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	fmt.Printf("R35FUZZ terminated %s\n", r35ChildRun(string(src)))
}

// ---- parent

type r35Run struct {
	Index   int    `json:"index"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
	Static  string `json:"static"`
	Seconds string `json:"seconds"`
}

func r35Static(src string) string {
	r := dvmscreen.Analyze(src)
	h := r.Hazards()
	if len(h) == 0 {
		return "none"
	}
	return strings.Join(h, "+")
}

func r35Child(dir string, i int, src string) (outcome, detail string, el time.Duration) {
	path := filepath.Join(dir, fmt.Sprintf("p%05d.bas", i))
	if err := os.WriteFile(path, []byte(src), 0600); err != nil {
		return "crashed", err.Error(), 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), r35fWall)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestR35ResourceFuzzChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), r35fChildEnv+"="+path)
	t0 := time.Now()
	out, err := cmd.Output()
	el = time.Since(t0)
	text := string(out)
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		return "hung", "", el
	case strings.Contains(text, "R35FUZZ amplified"):
		return "amplified", "", el
	case err == nil && strings.Contains(text, "R35FUZZ terminated "):
		line := text[strings.Index(text, "R35FUZZ terminated ")+len("R35FUZZ terminated "):]
		if j := strings.IndexByte(line, '\n'); j >= 0 {
			line = line[:j]
		}
		return "terminated", line, el
	}
	if len(text) > 200 {
		text = text[len(text)-200:]
	}
	return "crashed", fmt.Sprintf("%v %s", err, text), el
}

// r35Classified: a hang needs DVM-S1; an amplification or a slow run needs a HEX chain.
func r35Classified(r r35Run) bool {
	switch r.Outcome {
	case "terminated":
		return true
	case "hung":
		return strings.Contains(r.Static, "dvms1") || strings.Contains(r.Static, "hexchain")
	case "amplified":
		return strings.Contains(r.Static, "hexchain")
	}
	return false
}

func TestR35ResourceFuzz(t *testing.T) { // the child runs only TestR35ResourceFuzzChild (-test.run anchored)
	n, seed := 40, int64(35)
	if v, err := strconv.Atoi(os.Getenv("DERO_R35_DVMFUZZ_N")); err == nil && v > 0 {
		n = v
	}
	if v, err := strconv.ParseInt(os.Getenv("DERO_R35_DVMFUZZ_SEED"), 10, 64); err == nil {
		seed = v
	}
	g := &r35gen{r: rand.New(rand.NewSource(seed))}
	psrc, pwant := r35PrivateSeeds(t)
	progs := append(append([]string{}, psrc...), r35Seeds...)
	for i := 0; i < n; i++ {
		progs = append(progs, g.program())
	}
	dir := t.TempDir()
	runs := make([]r35Run, len(progs))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	t0 := time.Now()
	for i, src := range progs {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, src string) {
			defer wg.Done()
			defer func() { <-sem }()
			o, d, el := r35Child(dir, i, src)
			runs[i] = r35Run{Index: i, Outcome: o, Detail: d, Static: r35Static(src), Seconds: fmt.Sprintf("%.2f", el.Seconds())}
		}(i, src)
	}
	wg.Wait()
	counts := map[string]int{}
	var unclassified []r35Run
	for _, r := range runs {
		counts[r.Outcome]++
		counts["static_"+r.Static]++
		counts[r.Outcome+"/"+r.Static]++
		if !r35Classified(r) {
			unclassified = append(unclassified, r)
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("%-28s %d", k, counts[k])
	}
	// the seeds pin each outcome class: the private hazard seeds their recorded outcome (S1 hangs, the HEX loop
	// amplifies), the line limit and the trivial one terminate
	for i, want := range append(pwant, "terminated", "terminated") {
		if runs[i].Outcome != want {
			t.Errorf("seed %d: %s (%s), want %s", i, runs[i].Outcome, runs[i].Detail, want)
		}
	}
	if out := os.Getenv("DERO_R35_DVMFUZZ_OUT"); out != "" {
		rec := map[string]interface{}{"kind": "dvm_resource_fuzz", "test": "dvm:TestR35ResourceFuzz", "seed": seed,
			"programs": len(progs), "seeds": len(r35Seeds) + len(psrc), "wall_limit_s": r35fWall.Seconds(), "heap_cap_bytes": r35fHeapCap,
			"counts": counts, "unclassified": len(unclassified), "wall_seconds": time.Since(t0).Seconds()}
		b, _ := json.MarshalIndent(rec, "", " ")
		os.WriteFile(out, append(b, '\n'), 0600)
	}
	for _, r := range unclassified {
		t.Errorf("UNCLASSIFIED %s (static %s): program %d\n%s", r.Outcome, r.Static, r.Index, progs[r.Index])
	}
}
