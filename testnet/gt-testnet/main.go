// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8

// gt-testnet starts, inspects and stops an isolated DERO testnet of derod --testnet nodes on loopback (R34 W34-11,
// GT-B2). It runs derod's own flags only; nothing it does changes what a node computes.
//
//	gt-testnet plan   --dir D [--nodes N] [--port P]            print the plan (argv + env per node) as JSON
//	gt-testnet check  -- <derod args...>                         exit 0 when the argv is an isolated node (env: this process's)
//	gt-testnet up     --dir D --derod BIN [--nodes N] [--port P] [--wait S]
//	gt-testnet status --dir D                                    GetInfo of every node (testnet flag, height, peers)
//	gt-testnet down   --dir D [--wait S]                         SIGTERM the nodes this tool started, wait for exit
//	gt-testnet produce --dir D --miner BIN --wallet ADDR [--node I] [--cpu-max P]   start the block producer
//	gt-testnet produce --dir D --stop [--name nodeI]             stop it (every producer without --name; down too)
//	gt-testnet node-stop  --dir D --name nodeI [--wait S]        stop one node (a firewall-free partition)
//	gt-testnet node-start --dir D --name nodeI                   restart it from its recorded argv/env (heal)
//
// up refuses to start a node whose argv fails testnet.Check, writes D/nodes.json (pid, argv, ports), starts each derod
// under nice -n 15 with stdin closed (derod then runs until SIGTERM) and its console in D/<node>/console.log, and
// succeeds only when every node answers DERO.GetInfo with testnet=true. down signals only pids recorded in nodes.json
// whose command line still names that node's data dir.
//
// R35 GT-B135(b) (TN-07): up writes nodes.json after EVERY start (temp file + atomic rename), and when a later node
// cannot be started, or the nodes never all answer, it SIGTERMs every node it started and leaves nodes.json naming
// them, so a failed up leaves no derod running and no orphan that down cannot find. --stock-derod runs the LAST node
// on another binary (a stock upstream build, GT-B134): the upstream derod has no --p2p-nat flag and no UPnP/NAT-PMP
// code, so that node's argv drops the flag (testnet.Check accepts its absence).
//
// R35 GT-B134 (TN-03): produce is the testnet's block producer, a harness function and not miner-performance work:
// ONE dero-miner thread at nice 15 with a capped duty cycle (--cpu-max, default 25, at most 50), mining node I's
// loopback getwork with --testnet. Its record is D/producer.json; produce --stop and down signal only a pid whose
// command line still names that getwork address.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/deroproject/derohe/testnet"
)

type record struct {
	testnet.Node
	Pid   int      `json:"pid"`
	Argv  []string `json:"argv"`
	Env   []string `json:"env"`
	Derod string   `json:"derod,omitempty"`
	Stock bool     `json:"stock,omitempty"`
}

// producer is the block producer started by produce (D/producer.json)
type producer struct {
	Pid     int      `json:"pid"`
	Argv    []string `json:"argv"`
	Getwork string   `json:"getwork"`
	Node    string   `json:"node"`
	CPUMax  int      `json:"cpu_max"`
	Started string   `json:"started"`
}

// MaxProducerCPU caps the producer's per-thread duty cycle: the testnet producer is a low-intensity loopback harness
// function next to the mainnet node, never a hashrate lever
const MaxProducerCPU = 50

type info struct {
	Name     string `json:"name"`
	RPC      string `json:"rpc"`
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	Testnet  bool   `json:"testnet"`
	Height   int64  `json:"height"`
	Topo     int64  `json:"topoheight"`
	In       uint64 `json:"incoming_connections_count"`
	Out      uint64 `json:"outgoing_connections_count"`
	Version  string `json:"version"`
	Network  string `json:"network"`
	PidAlive bool   `json:"pid_alive"`
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: gt-testnet plan|check|up|status|down [flags]")
		return 2
	}
	fs := flag.NewFlagSet("gt-testnet "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "absolute base directory of the testnet")
	nodes := fs.Int("nodes", 2, "node count (1..8)")
	port := fs.Int("port", 47500, "first port; node i uses port+10*i .. +9")
	derod := fs.String("derod", "", "derod binary (up)")
	wait := fs.Int("wait", 60, "seconds to wait for RPC (up) or exit (down)")
	stock := fs.String("stock-derod", "", "up: the last node runs this binary (a stock upstream derod)")
	miner := fs.String("miner", "", "produce: dero-miner binary")
	wallet := fs.String("wallet", "", "produce: registered testnet address (deto1...) the blocks pay")
	node := fs.Int("node", 0, "produce: index of the node whose getwork it mines")
	cpuMax := fs.Int("cpu-max", 25, "produce: per-thread duty cycle percent (1..50)")
	stop := fs.Bool("stop", false, "produce: stop the producer(s)")
	name := fs.String("name", "", "node-stop/node-start: the node (node0..); produce --stop: only this node's producer")
	difficulty := fs.Uint64("difficulty", 0, "up: TESTNET_MINIMUM_DIFFICULTY = TESTNET_BOOTSTRAP_DIFFICULTY for every node (0 = the default 10000); needs a derod whose B141 check is network-scoped")
	topology := fs.String("topology", "mesh", "plan/up: mesh (every pair) or star (node0 dials the others; 2..3 nodes, see testnet.PlanStar)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	switch args[0] {
	case "plan":
		plan, err := planFor(*topology, *dir, *nodes, *port)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		return emit(stdout, records(plan))
	case "check":
		p := testnet.Check(fs.Args(), os.Environ())
		for _, s := range p {
			fmt.Fprintln(stdout, "NOT ISOLATED:", s)
		}
		if len(p) > 0 {
			return 3
		}
		fmt.Fprintln(stdout, "isolated")
		return 0
	case "up":
		return upWith(*dir, *derod, *stock, *topology, *nodes, *port, *wait, *difficulty, stdout, stderr)
	case "produce":
		if *stop {
			return produceStop(*dir, *name, *wait, stdout, stderr)
		}
		return produce(*dir, *miner, *wallet, *node, *cpuMax, stdout, stderr)
	case "status":
		recs, err := load(*dir)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		out := status(recs)
		code := emit(stdout, out)
		for _, i := range out {
			if !i.OK || !i.Testnet {
				return 3
			}
		}
		return code
	case "down":
		return down(*dir, *wait, stdout, stderr)
	case "node-stop":
		return nodeStop(*dir, *name, *wait, stdout, stderr)
	case "node-start":
		return nodeStart(*dir, *name, stdout, stderr)
	}
	fmt.Fprintln(stderr, "unknown command", args[0])
	return 2
}

func records(plan []testnet.Node) []record {
	out := make([]record, len(plan))
	for i := range plan {
		out[i] = record{Node: plan[i], Argv: testnet.Argv(plan, i), Env: testnet.Env()}
	}
	return out
}

// stockArgv: the upstream derod has no --p2p-nat (and no NAT code): drop the flag so its docopt parse succeeds
func stockArgv(argv []string) []string {
	out := make([]string, 0, len(argv))
	for _, a := range argv {
		if a == "--p2p-nat" || strings.HasPrefix(a, "--p2p-nat=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

// writeAtomic writes b to path through a temp file in the same dir and a rename (a reader never sees a partial file)
func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func saveState(dir string, recs []record) error {
	b, err := json.MarshalIndent(recs, "", " ")
	if err != nil { // R34 close (error-paths DF-3cab0f7c17): never write an empty state file
		return err
	}
	return writeAtomic(statePath(dir), b)
}

// stopStarted SIGTERMs (logging why) every started node (pid > 0 still owned) and waits up to wait seconds; returns the count left
func stopStarted(recs []record, wait int, why string, stdout io.Writer) int {
	for _, r := range recs {
		if r.Pid > 0 && owns(r) {
			syscall.Kill(r.Pid, syscall.SIGTERM)
			fmt.Fprintf(stdout, "%s: SIGTERM pid %d (%s)\n", r.Name, r.Pid, why)
		}
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	for {
		left := 0
		for _, r := range recs {
			if r.Pid > 0 && owns(r) {
				left++
			}
		}
		if left == 0 || time.Now().After(deadline) {
			return left
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func emit(w io.Writer, v interface{}) int {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return 1
	}
	fmt.Fprintln(w, string(b))
	return 0
}

func statePath(dir string) string { return filepath.Join(dir, "nodes.json") }

func load(dir string) ([]record, error) {
	if why := testnet.ForbiddenDir(dir); why != "" {
		return nil, errors.New(why)
	}
	b, err := os.ReadFile(statePath(dir))
	if err != nil {
		return nil, err
	}
	var recs []record
	return recs, json.Unmarshal(b, &recs)
}

func alive(pid int) bool { return pid > 0 && syscall.Kill(pid, 0) == nil }

// owns: the live process pid still runs with this node's data dir on its command line
func owns(r record) bool {
	if !alive(r.Pid) {
		return false
	}
	out, err := exec.Command("ps", "-p", strconv.Itoa(r.Pid), "-o", "command=").Output()
	return err == nil && strings.Contains(string(out), "--data-dir="+r.DataDir)
}

// planFor is the plan of a topology name. Pure.
func planFor(topology, dir string, n, port int) ([]testnet.Node, error) {
	switch topology {
	case "mesh":
		return testnet.Plan(dir, n, port)
	case "star":
		return testnet.PlanStar(dir, n, port)
	}
	return nil, fmt.Errorf("--topology %q: want mesh or star", topology)
}

// DifficultyEnv is the testnet difficulty recipe (config.Settings TESTNET_*, read by blockchain/difficulty.go only off
// mainnet): every node of one testnet must carry the same values, or they reject each other's blocks. nil for 0. Pure.
func DifficultyEnv(d uint64) []string {
	if d == 0 {
		return nil
	}
	v := strconv.FormatUint(d, 10)
	return []string{"TESTNET_MINIMUM_DIFFICULTY=" + v, "TESTNET_BOOTSTRAP_DIFFICULTY=" + v}
}

// afterStart runs after node i was started and recorded (a test reads nodes.json there)
var afterStart = func(i int) {}

func upWith(dir, derod, stock, topology string, n, port, wait int, difficulty uint64, stdout, stderr io.Writer) int {
	plan, err := planFor(topology, dir, n, port)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if derod == "" {
		fmt.Fprintln(stderr, "--derod is required")
		return 2
	}
	if old, err := load(dir); err == nil {
		for _, r := range old {
			if owns(r) {
				fmt.Fprintf(stderr, "%s is already running (pid %d): run down first\n", r.Name, r.Pid)
				return 2
			}
		}
	}
	recs := records(plan)
	for i := range recs {
		recs[i].Derod = derod
		recs[i].Env = append(recs[i].Env, DifficultyEnv(difficulty)...)
		if stock != "" && i == len(recs)-1 {
			recs[i].Derod, recs[i].Stock, recs[i].Argv = stock, true, stockArgv(recs[i].Argv)
		}
	}
	for _, r := range recs {
		if p := testnet.Check(r.Argv, r.Env); len(p) > 0 {
			fmt.Fprintf(stderr, "%s not isolated: %v\n", r.Name, p)
			return 3
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	// fail: a later start failed or the nodes never answered. Stop what this call started, keep nodes.json naming
	// them (pids included) so status/down still see the attempt.
	fail := func(code int, err error) int {
		if err != nil {
			fmt.Fprintln(stderr, err)
		}
		if left := stopStarted(recs, wait, "failed up", stdout); left > 0 {
			fmt.Fprintf(stderr, "%d started node(s) still running after %d s: run down\n", left, wait)
		}
		if err := saveState(dir, recs); err != nil {
			fmt.Fprintln(stderr, err)
		}
		return code
	}
	for i := range recs {
		r := &recs[i]
		if err := os.MkdirAll(r.DataDir, 0o700); err != nil {
			return fail(1, err)
		}
		logf, err := os.OpenFile(filepath.Join(r.DataDir, "console.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fail(1, err)
		}
		cmd := exec.Command("nice", append([]string{"-n", "15", r.Derod}, r.Argv...)...)
		cmd.Dir = r.DataDir // the plan passes --log-dir (derod's default log is next to its binary, shared by all nodes)
		cmd.Env = append(os.Environ(), r.Env...)
		cmd.Stdin = nil // /dev/null: derod's console reads EOF and waits for SIGTERM
		cmd.Stdout, cmd.Stderr = logf, logf
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			logf.Close()
			return fail(1, err)
		}
		logf.Close()
		r.Pid = cmd.Process.Pid
		go cmd.Wait()                                // reap
		if err := saveState(dir, recs); err != nil { // after EVERY start: down can always find what is running
			return fail(1, err)
		}
		afterStart(i)
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	var out []info
	for {
		out = status(recs)
		ready := true
		for _, i := range out {
			ready = ready && i.OK && i.Testnet
		}
		if ready || time.Now().After(deadline) {
			emit(stdout, out)
			if ready {
				return 0
			}
			return fail(3, fmt.Errorf("not every node answered GetInfo testnet=true in %d s", wait))
		}
		time.Sleep(time.Second)
	}
}

// producerPath: one producer per node (D/producer-<node>.json), so a partition can mine each side
func producerPath(dir, node string) string { return filepath.Join(dir, "producer-"+node+".json") }

// producerFiles: every producer record of dir (producer.json is the R35 first-run name, still stopped by down)
func producerFiles(dir string) []string {
	m, _ := filepath.Glob(filepath.Join(dir, "producer*.json"))
	return m
}

// ownsProducer: the live pid still runs a command line that names this producer's getwork address
func ownsProducer(p producer) bool {
	if !alive(p.Pid) {
		return false
	}
	out, err := exec.Command("ps", "-p", strconv.Itoa(p.Pid), "-o", "command=").Output()
	return err == nil && strings.Contains(string(out), "--daemon-rpc-address="+p.Getwork)
}

// ProducerArgv is the producer's dero-miner command line (without the binary): one thread, capped duty, testnet,
// no node RPC reads, no metrics listener. Pure.
func ProducerArgv(getwork, wallet string, cpuMax int) []string {
	return []string{"--wallet-address=" + wallet, "--daemon-rpc-address=" + getwork, "--mining-threads=1",
		"--cpu-max=" + strconv.Itoa(cpuMax), "--testnet", "--node-rpc-address=off", "--supervised"}
}

// checkProducer returns why a producer may not start ("" when it may). Pure.
func checkProducer(recs []record, nodeIdx int, wallet string, cpuMax int) string {
	if nodeIdx < 0 || nodeIdx >= len(recs) {
		return fmt.Sprintf("--node %d: the plan has %d node(s)", nodeIdx, len(recs))
	}
	if cpuMax < 1 || cpuMax > MaxProducerCPU {
		return fmt.Sprintf("--cpu-max %d: want 1..%d (a low-intensity producer)", cpuMax, MaxProducerCPU)
	}
	if !strings.HasPrefix(wallet, "deto1") {
		return "--wallet must be a testnet address (deto1...)"
	}
	if p := testnet.Check([]string{"--testnet", "--data-dir=/x", "--p2p-bind=" + recs[nodeIdx].P2P, "--rpc-bind=" + recs[nodeIdx].RPC,
		"--getwork-bind=" + recs[nodeIdx].Getwork, "--add-exclusive-node=" + recs[nodeIdx].P2P}, testnet.Env()); len(p) > 0 {
		return fmt.Sprintf("node %s getwork is not an isolated loopback address: %v", recs[nodeIdx].Name, p)
	}
	return ""
}

func produce(dir, miner, wallet string, nodeIdx, cpuMax int, stdout, stderr io.Writer) int {
	recs, err := load(dir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if miner == "" {
		fmt.Fprintln(stderr, "--miner is required")
		return 2
	}
	if why := checkProducer(recs, nodeIdx, wallet, cpuMax); why != "" {
		fmt.Fprintln(stderr, why)
		return 3
	}
	r := recs[nodeIdx]
	if b, err := os.ReadFile(producerPath(dir, r.Name)); err == nil {
		var old producer
		if json.Unmarshal(b, &old) == nil && ownsProducer(old) {
			fmt.Fprintf(stderr, "the producer of %s is already running (pid %d): produce --stop first\n", r.Name, old.Pid)
			return 2
		}
	}
	argv := ProducerArgv(r.Getwork, wallet, cpuMax)
	logf, err := os.OpenFile(filepath.Join(dir, "producer-"+r.Name+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer logf.Close()
	cmd := exec.Command("nice", append([]string{"-n", "15", miner}, argv...)...)
	cmd.Dir = dir
	cmd.Stdin = nil
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	go cmd.Wait()
	p := producer{Pid: cmd.Process.Pid, Argv: argv, Getwork: r.Getwork, Node: r.Name, CPUMax: cpuMax, Started: time.Now().UTC().Format(time.RFC3339)}
	b, _ := json.MarshalIndent(p, "", " ")
	if err := writeAtomic(producerPath(dir, r.Name), b); err != nil {
		syscall.Kill(p.Pid, syscall.SIGTERM)
		fmt.Fprintln(stderr, err)
		return 1
	}
	return emit(stdout, p)
}

// produceStop stops the producer of node name ("" = every producer of dir); 3 when one is still running after wait.
func produceStop(dir, name string, wait int, stdout, stderr io.Writer) int {
	if why := testnet.ForbiddenDir(dir); why != "" {
		fmt.Fprintln(stderr, why)
		return 2
	}
	files := producerFiles(dir)
	if name != "" {
		files = []string{producerPath(dir, name)}
	}
	var ps []producer
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var p producer
		if err := json.Unmarshal(b, &p); err != nil {
			fmt.Fprintln(stderr, f, err)
			return 2
		}
		if !ownsProducer(p) {
			fmt.Fprintf(stdout, "producer %s: pid %d not running as this producer, skipped\n", p.Node, p.Pid)
			continue
		}
		syscall.Kill(p.Pid, syscall.SIGTERM)
		fmt.Fprintf(stdout, "producer %s: SIGTERM pid %d\n", p.Node, p.Pid)
		ps = append(ps, p)
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	for {
		left := 0
		for _, p := range ps {
			if ownsProducer(p) {
				left++
			}
		}
		if left == 0 {
			return 0
		}
		if time.Now().After(deadline) {
			fmt.Fprintf(stderr, "%d producer(s) still running after %d s\n", left, wait)
			return 3
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func findNode(recs []record, name string) int {
	for i, r := range recs {
		if r.Name == name {
			return i
		}
	}
	return -1
}

// nodeStop / nodeStart stop or (re)start ONE recorded node (a partition: firewall-free, the star's hub stopped cuts the
// leaves apart). start re-checks the recorded argv/env with testnet.Check and runs the recorded binary at nice 15.
func nodeStop(dir, name string, wait int, stdout, stderr io.Writer) int {
	recs, err := load(dir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	i := findNode(recs, name)
	if i < 0 {
		fmt.Fprintf(stderr, "no node %q in nodes.json\n", name)
		return 2
	}
	if left := stopStarted(recs[i:i+1], wait, "node-stop", stdout); left > 0 {
		fmt.Fprintf(stderr, "%s still running after %d s\n", name, wait)
		return 3
	}
	return 0
}

func nodeStart(dir, name string, stdout, stderr io.Writer) int {
	recs, err := load(dir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	i := findNode(recs, name)
	if i < 0 {
		fmt.Fprintf(stderr, "no node %q in nodes.json\n", name)
		return 2
	}
	r := &recs[i]
	if owns(*r) {
		fmt.Fprintf(stderr, "%s is already running (pid %d)\n", r.Name, r.Pid)
		return 2
	}
	if p := testnet.Check(r.Argv, r.Env); len(p) > 0 || r.Derod == "" {
		fmt.Fprintf(stderr, "%s: recorded argv not isolated or no binary: %v\n", r.Name, p)
		return 3
	}
	logf, err := os.OpenFile(filepath.Join(r.DataDir, "console.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer logf.Close()
	cmd := exec.Command("nice", append([]string{"-n", "15", r.Derod}, r.Argv...)...)
	cmd.Dir = r.DataDir
	cmd.Env = append(os.Environ(), r.Env...)
	cmd.Stdin = nil
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	go cmd.Wait()
	r.Pid = cmd.Process.Pid
	if err := saveState(dir, recs); err != nil {
		syscall.Kill(r.Pid, syscall.SIGTERM)
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "%s: started pid %d\n", r.Name, r.Pid)
	return 0
}

var client = &http.Client{Timeout: 3 * time.Second}

// getInfo: DERO.GetInfo without params (derod answers -32602 to a params object it does not expect)
func getInfo(rpc string) (info, error) {
	var i info
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"DERO.GetInfo"}`)
	resp, err := client.Post("http://"+rpc+"/json_rpc", "application/json", bytes.NewReader(body))
	if err != nil {
		return i, err
	}
	defer resp.Body.Close()
	var r struct {
		Result *info `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return i, err
	}
	if r.Error != nil || r.Result == nil {
		return i, fmt.Errorf("GetInfo answered no result")
	}
	return *r.Result, nil
}

func status(recs []record) []info {
	out := make([]info, len(recs))
	for k, r := range recs {
		i, err := getInfo(r.RPC)
		if err != nil {
			i.Error = err.Error()
		} else {
			i.OK = true
		}
		i.Name, i.RPC, i.PidAlive = r.Name, r.RPC, alive(r.Pid)
		out[k] = i
	}
	return out
}

func down(dir string, wait int, stdout, stderr io.Writer) int {
	recs, err := load(dir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	produceStop(dir, "", wait, stdout, stderr) // the producers first: it mines a node that is about to stop
	for _, r := range recs {
		if owns(r) {
			syscall.Kill(r.Pid, syscall.SIGTERM)
			fmt.Fprintf(stdout, "%s: SIGTERM pid %d\n", r.Name, r.Pid)
		} else {
			fmt.Fprintf(stdout, "%s: pid %d not running as this node, skipped\n", r.Name, r.Pid)
		}
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	for {
		left := 0
		for _, r := range recs {
			if owns(r) {
				left++
			}
		}
		if left == 0 {
			fmt.Fprintln(stdout, "all nodes stopped")
			return 0
		}
		if time.Now().After(deadline) {
			fmt.Fprintf(stderr, "%d node(s) still running after %d s\n", left, wait)
			return 3
		}
		time.Sleep(500 * time.Millisecond)
	}
}
