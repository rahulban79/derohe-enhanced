package rpc

// r34 GT-B46 (DVM-S1 RPC-side mitigation) and the GT-B55 replay budget (r34_estimate_guard.go). Simulator chain or
// in-memory graviton only; no network.

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/graviton"
)

// the DVM-S1 reproducer of the R34 report (dvm/r34_diff_test.go:380, rft GT-B46): 10 GOTO 20 / 20 / 30 RETURN 0
const r34S1Hang = "Function Initialize() Uint64\n10 GOTO 20\n20\n30 RETURN 0\nEnd Function\n"

func r34_parse(t *testing.T, src string) dvm.SmartContract {
	t.Helper()
	sc, _, err := dvm.ParseSmartContract(src)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, src)
	}
	return sc
}

// every jump form the interpreter reads (GOTO, IF THEN GOTO, IF THEN GOTO ELSE GOTO, base-0 numbers, mixed case, a
// comment-only line) is found; falling THROUGH an empty line, a jump to a missing line and a jump to a real line are
// not hazards (the interpreter steps past or errors on them, it does not loop)
func TestR34DVMS1HazardScreen(t *testing.T) {
	fn := func(body string) string {
		return "Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n\nFunction F(a Uint64) Uint64\n" + body + "End Function\n"
	}
	hazards := map[string]string{
		"reproducer":    r34S1Hang,
		"if-then":       fn("10 IF a == 1 THEN GOTO 20\n20\n30 RETURN 0\n"),
		"if-else":       fn("10 IF a == 1 THEN GOTO 30 ELSE GOTO 20\n20\n30 RETURN 0\n"),
		"hex-target":    fn("10 GOTO 0x14\n20\n30 RETURN 0\n"),
		"mixed-case":    fn("10 gOtO 20\n20\n30 RETURN 0\n"),
		"if-mixed-case": fn("10 iF a == 1 tHeN gOtO 20\n20\n30 RETURN 0\n"),
		"comment-line":  fn("10 GOTO 20\n20 // nothing but a comment\n30 RETURN 0\n"),
		"backward":      fn("10 RETURN 0\n20\n30 GOTO 20\n"),
	}
	for name, src := range hazards {
		if h := dvms1_jump_hazards(r34_parse(t, src)); len(h) != 1 {
			t.Fatalf("%s: hazards %v, want exactly 1", name, h)
		}
	}
	clean := map[string]string{
		"fall-through":   fn("10 STORE(\"a\", a)\n20\n30 RETURN 0\n"),
		"jump-real-line": fn("10 GOTO 30\n20\n30 RETURN 0\n"),
		"missing-target": fn("10 GOTO 40\n20\n30 RETURN 0\n"),
		"bad-number":     fn("10 GOTO x20\n20\n30 RETURN 0\n"),
		"if-real":        fn("10 IF a == 1 THEN GOTO 30 ELSE GOTO 40\n20\n30 RETURN 0\n40 RETURN 1\n"),
		"edge-contract":  r34EdgeFree,
	}
	for name, src := range clean {
		if h := dvms1_jump_hazards(r34_parse(t, src)); len(h) != 0 {
			t.Fatalf("%s: false hazards %v", name, h)
		}
	}
	// every repo contract (the game contracts, deployed or not) is clean
	for _, src := range r34RepoContracts(t) {
		if h := dvms1_jump_hazards(r34_parse(t, src.code)); len(h) != 0 {
			t.Fatalf("%s: hazards %v", src.name, h)
		}
	}
}

// a contract that uses every jump form against non-empty targets
const r34EdgeFree = `Function Initialize() Uint64
10 DIM i as Uint64
20 LET i = 0
30 IF i >= 3 THEN GOTO 60
40 LET i = i + 1
50 GOTO 30
60 IF i == 3 THEN GOTO 80 ELSE GOTO 70
70 RETURN 1
80 RETURN 0
End Function
`

// the install estimate of the reproducer is refused at once with -32602 (kind sc_code), before any simulation
func TestR34GasEstimateDVMS1Refused(t *testing.T) {
	_, _, done := r25_sim(t, 2)
	defer done()
	before := estimate_s1_refused.Get()
	start := time.Now()
	_, err := GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: r34S1Hang})
	var ie *InputRefusedError
	if !errors.As(err, &ie) || ie.Kind != "sc_code" || !strings.Contains(err.Error(), "DVM-S1") {
		t.Fatalf("hang source: err %v", err)
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("refusal took %v", el)
	}
	if estimate_s1_refused.Get() != before+1 {
		t.Fatal("rpc_estimate_dvms1_refused_total not counted")
	}
	// an ordinary contract still estimates
	if r, err := GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: r34EdgeFree}); err != nil || r.Status != "OK" {
		t.Fatalf("clean contract: %v %+v", err, r)
	}
}

// with the screen off, the REAL hang reaches the deadline backstop: the call answers an error within the deadline,
// the abandoned simulation is counted, and once estimate_runaway_max are abandoned the method refuses at once.
// NOTE: the abandoned goroutine spins in dvm incrementIP until this test process exits (DVM-S1 cannot be stopped from
// outside the DVM; that is exactly why the cap exists).
var r34RealHangOnce int32 // one leaked spinning goroutine per test process, whatever -count says

func TestR34GasEstimateDeadlineRealHang(t *testing.T) {
	if !atomic.CompareAndSwapInt32(&r34RealHangOnce, 0, 1) {
		t.Skip("the real DVM-S1 hang was already run in this process (its goroutine still spins); not leaking another")
	}
	_, _, done := r25_sim(t, 2)
	defer done()
	// the abandoned simulation is forgotten when the test ends, so later tests see the default capacity (it keeps
	// spinning until the process exits)
	defer atomic.AddInt64(&estimate_runaway, -1)
	estimate_guard_mu.Lock()
	old_d, old_max := estimate_deadline, estimate_runaway_max
	estimate_deadline, estimate_runaway_max = 300*time.Millisecond, atomic.LoadInt64(&estimate_runaway)+1
	estimate_guard_mu.Unlock()
	atomic.StoreInt32(&estimate_screen_off, 1)
	defer func() {
		atomic.StoreInt32(&estimate_screen_off, 0)
		estimate_guard_mu.Lock()
		estimate_deadline, estimate_runaway_max = old_d, old_max
		estimate_guard_mu.Unlock()
	}()
	before, runaway := estimate_deadline_total.Get(), atomic.LoadInt64(&estimate_runaway)
	start := time.Now()
	_, err := GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: r34S1Hang})
	el := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("real hang: err %v", err)
	}
	if el < 300*time.Millisecond || el > 2*time.Second {
		t.Fatalf("real hang answered after %v, want ~300 ms", el)
	}
	if estimate_deadline_total.Get() != before+1 || atomic.LoadInt64(&estimate_runaway) != runaway+1 {
		t.Fatalf("deadline %d->%d runaway %d->%d", before, estimate_deadline_total.Get(), runaway, atomic.LoadInt64(&estimate_runaway))
	}
	// capacity: the next estimate (even a clean one) is refused at once
	cap_before := estimate_capacity_refused.Get()
	start = time.Now()
	_, err = GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: r34EdgeFree})
	if err == nil || !strings.Contains(err.Error(), "still running") || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("capacity refusal: %v after %v", err, time.Since(start))
	}
	if estimate_capacity_refused.Get() != cap_before+1 {
		t.Fatal("rpc_estimate_capacity_refused_total not counted")
	}
}

// the deadline runner on a simulation that ends late: counted while it runs, uncounted once it returns; a panic in the
// simulation is an internal error, not a crash; ctx cancellation ends the wait
func TestR34EstimateBoundedRunner(t *testing.T) {
	estimate_guard_mu.Lock()
	old_d, old_max := estimate_deadline, estimate_runaway_max
	estimate_deadline, estimate_runaway_max = 50*time.Millisecond, 1<<30
	estimate_guard_mu.Unlock()
	defer func() {
		estimate_guard_mu.Lock()
		estimate_deadline, estimate_runaway_max = old_d, old_max
		estimate_guard_mu.Unlock()
	}()
	base := atomic.LoadInt64(&estimate_runaway)
	release := make(chan struct{})
	o := estimate_bounded(context.Background(), func() gas_estimate_out { <-release; return gas_estimate_out{} })
	if o.err == nil || !strings.Contains(o.err.Error(), "deadline") || atomic.LoadInt64(&estimate_runaway) != base+1 {
		t.Fatalf("late sim: %v runaway %d", o.err, atomic.LoadInt64(&estimate_runaway)-base)
	}
	close(release)
	for i := 0; i < 200 && atomic.LoadInt64(&estimate_runaway) != base; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if atomic.LoadInt64(&estimate_runaway) != base {
		t.Fatal("a returned simulation stayed counted as runaway")
	}
	o = estimate_bounded(context.Background(), func() gas_estimate_out { panic("boom") })
	if o.err == nil || !strings.Contains(o.err.Error(), "internal error") {
		t.Fatalf("panic: %v", o.err)
	}
	o = estimate_bounded(context.Background(), func() gas_estimate_out { return gas_estimate_out{result: rpc.GasEstimate_Result{Status: "OK"}} })
	if o.err != nil || o.result.Status != "OK" {
		t.Fatalf("fast sim: %+v", o)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	release2 := make(chan struct{})
	defer close(release2)
	o = estimate_bounded(ctx, func() gas_estimate_out { <-release2; return gas_estimate_out{} })
	if o.err == nil || !strings.Contains(o.err.Error(), "cancel") {
		t.Fatalf("cancelled ctx: %v", o.err)
	}
	for v, want := range map[string]time.Duration{"": ESTIMATE_DEADLINE_DEFAULT, "x": ESTIMATE_DEADLINE_DEFAULT, "-5": ESTIMATE_DEADLINE_DEFAULT,
		"1": ESTIMATE_DEADLINE_MIN, "999999": ESTIMATE_DEADLINE_MAX, "2500": 2500 * time.Millisecond} {
		if got := estimate_deadline_from_env(func(string) string { return v }); got != want {
			t.Fatalf("%s=%q -> %v, want %v", ENV_ESTIMATE_DEADLINE_MS, v, got, want)
		}
	}
}

// the call path screens the INSTALLED contract read from the estimate's snapshot (in-memory graviton)
func TestR34DVMS1InstalledScreen(t *testing.T) {
	store, err := graviton.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	var scid, clean crypto.Hash
	scid[0], scid[1] = 0x34, 0x46
	clean[0], clean[1] = 0x34, 0x47
	ss, _ := store.LoadSnapshot(0)
	var trees []*graviton.Tree
	for id, code := range map[crypto.Hash]string{scid: r34S1Hang, clean: r34EdgeFree} {
		tree, err := ss.GetTree(string(id[:]))
		if err != nil {
			t.Fatal(err)
		}
		v := dvm.Variable{Type: dvm.String, ValueString: code}
		if err := tree.Put(dvm.SC_Code_Key(id), v.MarshalBinaryPanic()); err != nil {
			t.Fatal(err)
		}
		trees = append(trees, tree)
	}
	meta, _ := ss.GetTree(config.SC_META)
	trees = append(trees, meta)
	if _, err := graviton.Commit(trees...); err != nil {
		t.Fatal(err)
	}
	ss, _ = store.LoadSnapshot(0)
	call := func(id crypto.Hash) rpc.Arguments {
		return rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)}, {Name: rpc.SCID, DataType: rpc.DataHash, Value: id}}
	}
	var ie *InputRefusedError
	if err := screen_installed_scid(ss, call(scid)); !errors.As(err, &ie) || ie.Kind != "scid" {
		t.Fatalf("installed hazard: %v", err)
	}
	if err := screen_installed_scid(ss, call(clean)); err != nil {
		t.Fatalf("installed clean: %v", err)
	}
	var missing crypto.Hash
	missing[0] = 0x99
	if err := screen_installed_scid(ss, call(missing)); err != nil {
		t.Fatalf("not installed: %v (the simulator answers 'not installed' as before)", err)
	}
	if err := screen_installed_scid(ss, rpc.Arguments{}); err != nil {
		t.Fatalf("no scid: %v", err)
	}
}

// GT-B55: the replay that locates a refusing RETURN draws on a node-wide budget; when it is spent the answer keeps its
// gas figures and says "line not located"
func TestR34EstimateReplayBudget(t *testing.T) {
	_, _, done := r25_sim(t, 2)
	defer done()
	refusing := "Function Initialize() Uint64\n10 STORE(\"a\", 1)\n20 RETURN 1\nEnd Function\n"
	estimate_guard_mu.Lock()
	old := estimate_replay
	estimate_replay = rate.NewLimiter(rate.Every(time.Hour), 1)
	estimate_guard_mu.Unlock()
	defer func() { estimate_guard_mu.Lock(); estimate_replay = old; estimate_guard_mu.Unlock() }()
	_, err := GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: refusing})
	if err == nil || !strings.Contains(err.Error(), "line 20") {
		t.Fatalf("first refusal should locate line 20: %v", err)
	}
	skipped := estimate_replay_skipped.Get()
	_, err = GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: refusing})
	if err == nil || !strings.Contains(err.Error(), "line not located") || !strings.Contains(err.Error(), "gascompute") {
		t.Fatalf("budget spent: %v", err)
	}
	if estimate_replay_skipped.Get() != skipped+1 {
		t.Fatal("rpc_estimate_replay_skipped_total not counted")
	}
	// one at a time: a replay already running makes the next skip
	atomic.StoreInt32(&estimate_replay_busy, 1)
	if _, ok := estimate_replay_admit(); ok {
		t.Fatal("a second concurrent replay was admitted")
	}
	atomic.StoreInt32(&estimate_replay_busy, 0)
}

type r34_src struct{ name, code string }

// r34RepoContracts reads every .bas under gametheory/contracts (deployed, frozen and new versions alike)
func r34RepoContracts(t *testing.T) (out []r34_src) {
	t.Helper()
	root := filepath.Join("..", "..", "..", "gametheory", "contracts")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".bas") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if _, _, perr := dvm.ParseSmartContract(string(b)); perr == nil {
			out = append(out, r34_src{p, string(b)})
		}
		return nil
	})
	if err != nil || len(out) < 6 {
		t.Fatalf("repo contracts: %d parsed, err %v", len(out), err)
	}
	repo := len(out)
	// mainnet contract sources read with DERO.GetSC (the dvm differential's DVM_R34_MAINNET_DIR, *.bas, not committed)
	if dir := os.Getenv("DVM_R34_MAINNET_DIR"); dir != "" {
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil && strings.HasSuffix(e.Name(), ".bas") {
				if _, _, perr := dvm.ParseSmartContract(string(b)); perr == nil {
					out = append(out, r34_src{"mainnet:" + e.Name(), string(b)})
				}
			}
		}
	}
	t.Logf("%d repo contracts and %d mainnet contract sources screened", repo, len(out)-repo)
	return
}
