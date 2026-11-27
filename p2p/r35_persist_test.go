package p2p

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sync/atomic"
	"testing"
	"time"
)

// TestR35PersistLoopFires: persist_loop calls its save hook on a shortened ticker and returns when exit closes.
func TestR35PersistLoopFires(t *testing.T) {
	var n int32
	exit := make(chan bool)
	done := make(chan struct{})
	go func() { persist_loop(10*time.Millisecond, exit, func() { atomic.AddInt32(&n, 1) }); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&n) < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	close(exit)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("persist_loop did not return after exit closed")
	}
	if got := atomic.LoadInt32(&n); got < 3 {
		t.Fatalf("save fired %d times in 2 s at a 10 ms period, want >= 3", got)
	}
}

// TestR35PersistStartedInEveryDialMode (B368, P2P-06): with --add-exclusive-node the engine never starts
// maintain_connection_to_peers, so the save must be started unconditionally from P2P_Init (a top-level go statement,
// not inside any if) and must no longer live in maintain_connection_to_peers.
func TestR35PersistStartedInEveryDialMode(t *testing.T) {
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, "controller.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var initTop, inMaintain bool
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		switch fd.Name.Name {
		case "P2P_Init":
			for _, st := range fd.Body.List {
				g, ok := st.(*ast.GoStmt)
				if !ok {
					continue
				}
				if id, ok := g.Call.Fun.(*ast.Ident); ok && id.Name == "persist_loop" && len(g.Call.Args) == 3 {
					if a, ok := g.Call.Args[2].(*ast.Ident); ok && a.Name == "persist_state" {
						initTop = true
					}
				}
			}
		case "maintain_connection_to_peers":
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && (id.Name == "save_peer_list" || id.Name == "save_ban_list" || id.Name == "persist_state") {
					inMaintain = true
				}
				return true
			})
		}
	}
	if !initTop {
		t.Fatal("P2P_Init does not start `go persist_loop(PERSIST_EVERY, Exit_Event, persist_state)` unconditionally")
	}
	if inMaintain {
		t.Fatal("maintain_connection_to_peers still saves (the --add-exclusive-node mode never runs it)")
	}
}
