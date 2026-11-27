package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/deroproject/derohe/testnet"
)

func TestR34GtTestnetPlanAndRefusals(t *testing.T) {
	dir := t.TempDir()
	var out, errb bytes.Buffer
	if rc := run([]string{"plan", "--dir", dir, "--nodes", "2", "--port", "47500"}, &out, &errb); rc != 0 {
		t.Fatalf("plan rc %d: %s", rc, errb.String())
	}
	var recs []record
	if err := json.Unmarshal(out.Bytes(), &recs); err != nil || len(recs) != 2 || recs[1].RPC != "127.0.0.1:47512" {
		t.Fatalf("plan output %v %s", err, out.String())
	}
	for name, args := range map[string][]string{
		"relative dir":  {"plan", "--dir", "rel"},
		"reserved port": {"plan", "--dir", dir, "--port", "10095", "--nodes", "1"},
		"up no derod":   {"up", "--dir", dir, "--port", "47500"},
		"status none":   {"status", "--dir", dir},
		"down none":     {"down", "--dir", dir},
		"unknown":       {"frobnicate"},
	} {
		out.Reset()
		errb.Reset()
		if rc := run(args, &out, &errb); rc == 0 {
			t.Errorf("%s: rc 0", name)
		}
	}
	// check: the plan's own argv passes only with the plan's env
	os.Unsetenv("SKIP_SEED_NODES")
	out.Reset()
	if rc := run(append([]string{"check", "--"}, recs[0].Argv...), &out, &errb); rc != 3 || !strings.Contains(out.String(), "SKIP_SEED_NODES") {
		t.Fatalf("check without env: rc %d %s", rc, out.String())
	}
	t.Setenv("SKIP_SEED_NODES", "1")
	os.Unsetenv("DERO_NTP_DISABLE")
	out.Reset()
	if rc := run(append([]string{"check", "--"}, recs[0].Argv...), &out, &errb); rc != 3 || !strings.Contains(out.String(), "DERO_NTP_DISABLE") { // r34c GT-B55
		t.Fatalf("check without the NTP switch: rc %d %s", rc, out.String())
	}
	t.Setenv("DERO_NTP_DISABLE", "1")
	out.Reset()
	if rc := run(append([]string{"check", "--"}, recs[0].Argv...), &out, &errb); rc != 0 {
		t.Fatalf("check with env: rc %d %s", rc, out.String())
	}
	// down signals nothing it does not own: a record whose pid is this test process is skipped
	b, _ := json.Marshal([]record{{Node: recs[0].Node, Pid: os.Getpid()}})
	os.WriteFile(filepath.Join(dir, "nodes.json"), b, 0o600)
	out.Reset()
	if rc := run([]string{"down", "--dir", dir, "--wait", "1"}, &out, &errb); rc != 0 || !strings.Contains(out.String(), "skipped") {
		t.Fatalf("down on a foreign pid: rc %d %s", rc, out.String())
	}
}

// fakeDerod writes a shell script that runs until SIGTERM; ps shows its argv (with --data-dir=...), so owns() matches
func fakeDerod(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "fake-derod")
	if err := os.WriteFile(p, []byte("#!/bin/sh\ntrap 'exit 0' TERM\nwhile :; do sleep 1 & wait $!; done\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// reap kills every process a test (or a planted mutant) left in dir's records: a failing test leaks nothing
func reap(t *testing.T, dir string) {
	t.Cleanup(func() {
		if recs, err := load(dir); err == nil {
			for _, r := range recs {
				if r.Pid > 0 && owns(r) {
					syscall.Kill(r.Pid, syscall.SIGKILL)
				}
			}
		}
		for _, f := range producerFiles(dir) {
			var p producer
			if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &p) == nil && ownsProducer(p) {
				syscall.Kill(p.Pid, syscall.SIGKILL)
			}
		}
	})
}

func loadRecs(t *testing.T, dir string) []record {
	recs, err := load(dir)
	if err != nil {
		t.Fatalf("nodes.json after a failed up: %v", err)
	}
	return recs
}

// R35 GT-B135(b) (TN-07): node1 cannot start (its data dir is a file): up must stop node0 and leave nodes.json naming it
func TestR35UpPartialFailureStopsStarted(t *testing.T) {
	dir := t.TempDir()
	reap(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "node1"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	seen := -1 // nodes.json read right after node0 started, before node1 is tried (an up killed there leaves no orphan)
	afterStart = func(i int) {
		if r, err := load(dir); err == nil && i == 0 && len(r) == 2 && r[0].Pid > 0 {
			seen = r[0].Pid
		}
	}
	defer func() { afterStart = func(int) {} }()
	var out, errb bytes.Buffer
	rc := run([]string{"up", "--dir", dir, "--derod", fakeDerod(t), "--nodes", "2", "--port", "52000", "--wait", "5"}, &out, &errb)
	if seen <= 0 {
		t.Fatalf("nodes.json did not name node0 right after its start")
	}
	if rc != 1 {
		t.Fatalf("up with a failing node1: rc %d (want 1) %s", rc, errb.String())
	}
	recs := loadRecs(t, dir)
	if len(recs) != 2 || recs[0].Pid <= 0 || recs[1].Pid != 0 {
		t.Fatalf("nodes.json does not name the started node0: %+v", recs)
	}
	if alive(recs[0].Pid) {
		syscall.Kill(recs[0].Pid, syscall.SIGKILL)
		t.Fatalf("node0 (pid %d) still running after a failed up", recs[0].Pid)
	}
	if _, err := os.Stat(statePath(dir) + ".tmp"); err == nil {
		t.Errorf("a temp state file was left behind")
	}
}

// the nodes never answer GetInfo: up must stop them (rc 3), not leave them running
func TestR35UpNotReadyStopsNodes(t *testing.T) {
	dir := t.TempDir()
	reap(t, dir)
	var out, errb bytes.Buffer
	rc := run([]string{"up", "--dir", dir, "--derod", fakeDerod(t), "--stock-derod", fakeDerod(t), "--nodes", "2", "--port", "52100", "--wait", "4"}, &out, &errb)
	if rc != 3 {
		t.Fatalf("up with silent nodes: rc %d (want 3) %s", rc, errb.String())
	}
	recs := loadRecs(t, dir)
	for _, r := range recs {
		if r.Pid <= 0 || alive(r.Pid) {
			syscall.Kill(r.Pid, syscall.SIGKILL)
			t.Fatalf("%s pid %d not started or still running", r.Name, r.Pid)
		}
	}
	// the stock node runs the other binary without --p2p-nat; the others keep it
	if !recs[1].Stock || recs[1].Derod == recs[0].Derod || strings.Contains(strings.Join(recs[1].Argv, " "), "--p2p-nat") ||
		!strings.Contains(strings.Join(recs[0].Argv, " "), "--p2p-nat=off") {
		t.Fatalf("stock node record wrong: %+v / %+v", recs[0], recs[1])
	}
	if p := testnet.Check(recs[1].Argv, recs[1].Env); len(p) > 0 {
		t.Fatalf("the stock argv is not isolated: %v", p)
	}
}

// R35 GT-B134: the producer is one thread at a capped duty on a planned loopback getwork; produce --stop and down stop it
func TestR35Producer(t *testing.T) {
	dir := t.TempDir()
	reap(t, dir)
	plan, _ := testnet.Plan(dir, 2, 52200)
	recs := records(plan)
	w := "deto1qysyntheticexampleaddress" // checkProducer reads only the hrp; not a real key
	for name, c := range map[string]struct {
		node, cpu int
		wallet    string
	}{"node out of range": {2, 25, w}, "cpu 0": {0, 0, w}, "cpu above cap": {0, MaxProducerCPU + 1, w}, "mainnet wallet": {0, 25, "dero1qy"}} {
		if why := checkProducer(recs, c.node, c.wallet, c.cpu); why == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	if why := checkProducer(recs, 1, w, MaxProducerCPU); why != "" {
		t.Fatalf("a legal producer refused: %s", why)
	}
	a := strings.Join(ProducerArgv(recs[1].Getwork, w, 25), " ")
	for _, want := range []string{"--mining-threads=1", "--testnet", "--cpu-max=25", "--daemon-rpc-address=127.0.0.1:52210", "--node-rpc-address=off"} {
		if !strings.Contains(a, want) {
			t.Errorf("producer argv %q lacks %s", a, want)
		}
	}
	if err := saveState(dir, recs); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if rc := run([]string{"produce", "--dir", dir, "--miner", fakeDerod(t), "--wallet", w, "--node", "1"}, &out, &errb); rc != 0 {
		t.Fatalf("produce rc %d %s", rc, errb.String())
	}
	var p producer
	b, _ := os.ReadFile(producerPath(dir, "node1"))
	if err := json.Unmarshal(b, &p); err != nil || !ownsProducer(p) {
		t.Fatalf("producer not running/recorded: %v %+v", err, p)
	}
	if rc := run([]string{"produce", "--dir", dir, "--miner", fakeDerod(t), "--wallet", w, "--node", "1"}, &out, &errb); rc != 2 {
		t.Errorf("a second producer on node1: rc %d (want 2)", rc)
	}
	if rc := run([]string{"produce", "--dir", dir, "--miner", fakeDerod(t), "--wallet", w, "--node", "0"}, &out, &errb); rc != 0 {
		t.Fatalf("a producer on the other side (node0): rc %d (want 0, one per node)", rc)
	}
	var p0 producer
	b0, _ := os.ReadFile(producerPath(dir, "node0"))
	json.Unmarshal(b0, &p0)
	if rc := run([]string{"down", "--dir", dir, "--wait", "5"}, &out, &errb); rc != 0 || ownsProducer(p) || ownsProducer(p0) {
		syscall.Kill(p.Pid, syscall.SIGKILL)
		syscall.Kill(p0.Pid, syscall.SIGKILL)
		t.Fatalf("down left the producer running: rc %d %s", rc, out.String())
	}
}

// the difficulty recipe is the same on every node (a node with another floor rejects the others' blocks)
func TestR35DifficultyEnvSameOnEveryNode(t *testing.T) {
	if DifficultyEnv(0) != nil {
		t.Fatalf("difficulty 0 sets env")
	}
	dir := t.TempDir()
	reap(t, dir)
	var out, errb bytes.Buffer
	run([]string{"up", "--dir", dir, "--derod", fakeDerod(t), "--stock-derod", fakeDerod(t), "--nodes", "3", "--topology", "star",
		"--port", "52300", "--wait", "1", "--difficulty", "1000"}, &out, &errb)
	recs := loadRecs(t, dir)
	for _, r := range recs {
		e := strings.Join(r.Env, " ")
		if !strings.Contains(e, "TESTNET_MINIMUM_DIFFICULTY=1000") || !strings.Contains(e, "TESTNET_BOOTSTRAP_DIFFICULTY=1000") {
			t.Errorf("%s env %q lacks the difficulty recipe", r.Name, e)
		}
		if alive(r.Pid) {
			syscall.Kill(r.Pid, syscall.SIGKILL)
			t.Errorf("%s left running", r.Name)
		}
	}
	if len(recs) != 3 || recs[0].Peers == nil || !strings.HasPrefix(recs[1].P2P, "[::1]") {
		t.Fatalf("star plan not recorded: %+v", recs)
	}
}

// R35 GT-B139: node-stop / node-start act on ONE recorded node; start refuses a running node, an unknown name and a
// recorded argv that is no longer isolated
func TestR35NodeStopStart(t *testing.T) {
	dir := t.TempDir()
	reap(t, dir)
	plan, _ := testnet.PlanStar(dir, 3, 52400)
	recs := records(plan)
	fake := fakeDerod(t)
	for i := range recs {
		recs[i].Derod = fake
		os.MkdirAll(recs[i].DataDir, 0o700)
	}
	if err := saveState(dir, recs); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if rc := run([]string{"node-start", "--dir", dir, "--name", "node0"}, &out, &errb); rc != 0 {
		t.Fatalf("node-start rc %d %s", rc, errb.String())
	}
	r0 := loadRecs(t, dir)[0]
	if !owns(r0) {
		t.Fatalf("node0 not running after node-start")
	}
	if rc := run([]string{"node-start", "--dir", dir, "--name", "node0"}, &out, &errb); rc != 2 {
		t.Errorf("a second node-start: rc %d (want 2)", rc)
	}
	if rc := run([]string{"node-start", "--dir", dir, "--name", "node9"}, &out, &errb); rc != 2 {
		t.Errorf("an unknown node: rc %d (want 2)", rc)
	}
	if rc := run([]string{"node-stop", "--dir", dir, "--name", "node0", "--wait", "5"}, &out, &errb); rc != 0 || owns(r0) {
		syscall.Kill(r0.Pid, syscall.SIGKILL)
		t.Fatalf("node-stop rc %d, still running %v", rc, owns(r0))
	}
	recs = loadRecs(t, dir)
	recs[1].Argv = append(recs[1].Argv, "--p2p-bind=0.0.0.0:52411")
	saveState(dir, recs)
	if rc := run([]string{"node-start", "--dir", dir, "--name", "node1"}, &out, &errb); rc != 3 {
		t.Errorf("a non-isolated recorded argv: rc %d (want 3)", rc)
	}
	if a := loadRecs(t, dir)[1]; a.Pid > 0 && alive(a.Pid) {
		syscall.Kill(a.Pid, syscall.SIGKILL)
		t.Fatalf("a non-isolated node was started")
	}
}
