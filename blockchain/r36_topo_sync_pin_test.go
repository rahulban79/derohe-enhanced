package blockchain

// R36 B31 (chainperf CP23c-7): test-only PIN of the per-block topo.map F_FULLFSYNC in storetopofs.Write
// (storetopo.go). Write syncs the topo.map when the state version differs from the previous write's, or is 0, unless
// the block id is all zero (a Clean / fast-sync placeholder). Measured cost 7.1 ms (builder) / 4.93 ms (verifier) per
// block (CP23c-7), i.e. ~0.04 % of an 18.52 s block. Decision (R36): KEEP the sync. Durability of the topo record of
// an accepted block is worth 0.04 %, the upstream comment ties this code to past corruption, and dropping it is a
// guarded change. Go's os.File.Sync is F_FULLFSYNC on darwin and cannot be counted from a test without a seam in
// non-test code, so the pin reads the parsed Write (go/ast) and checks the version bookkeeping it depends on; it
// also logs the cost on this machine (sync vs no-sync write). Planted mutation gm-r36-b31-drop-topo-sync.

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

func r36_func_src(t *testing.T, file, recv, name string) string {
	t.Helper()
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != name || fd.Recv == nil {
			continue
		}
		var b strings.Builder
		printer.Fprint(&b, fs, fd.Recv.List[0].Type)
		if b.String() != recv {
			continue
		}
		var out strings.Builder
		printer.Fprint(&out, fs, fd.Body)
		return out.String()
	}
	t.Fatalf("%s.%s not found in %s", recv, name, file)
	return ""
}

func TestR36TopoSyncPinned(t *testing.T) {
	body := r36_func_src(t, "storetopo.go", "*storetopofs", "Write")
	norm := strings.Join(strings.Fields(body), " ")
	want := "if s.last_state_version != state_version || state_version == 0 { if blid != zero_hash { s.topomapping.Sync() } } s.last_state_version = state_version"
	if !strings.Contains(norm, want) {
		t.Fatalf("the topo.map sync rule changed; want %q in storetopofs.Write, got:\n%s", want, norm)
	}
	if strings.Count(norm, "Sync()") != 1 {
		t.Fatalf("storetopofs.Write must sync exactly once per call site, got %d", strings.Count(norm, "Sync()"))
	}

	// the bookkeeping the rule depends on: last_state_version follows every write (also a zero-blid one)
	s := &storetopofs{}
	if err := s.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer s.topomapping.Close()
	var blid, zero [32]byte
	blid[0] = 1
	type step struct {
		id      [32]byte
		version uint64
	}
	for i, st := range []step{{blid, 5}, {blid, 5}, {zero, 9}, {blid, 0}, {blid, 7}} {
		if err := s.Write(int64(i), st.id, st.version, int64(i)); err != nil {
			t.Fatal(err)
		}
		if s.last_state_version != st.version {
			t.Fatalf("write %d: last_state_version %d, want %d", i, s.last_state_version, st.version)
		}
	}

	// the cost on this machine (logged, not asserted: it depends on the disk)
	med := func(fn func(i int)) time.Duration {
		var d []time.Duration
		for i := 0; i < 15; i++ {
			t0 := time.Now()
			fn(i)
			d = append(d, time.Since(t0))
		}
		sort.Slice(d, func(a, b int) bool { return d[a] < d[b] })
		return d[len(d)/2]
	}
	synced := med(func(i int) { s.Write(int64(10+i), blid, uint64(100+i), int64(i)) }) // a new version each time: sync
	same := med(func(i int) { s.Write(int64(40+i), blid, 99, int64(i)) })              // the same version: no sync
	if os.Getenv("R36_TOPO_SYNC_STRICT") == "1" && synced < 3*same {
		t.Fatalf("a new-version write (%v) is not slower than a same-version write (%v)", synced, same)
	}
	t.Logf("topo Write median: new version (F_FULLFSYNC) %v, same version %v", synced, same)
}
