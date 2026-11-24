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
//
// up refuses to start a node whose argv fails testnet.Check, writes D/nodes.json (pid, argv, ports), starts each derod
// under nice -n 15 with stdin closed (derod then runs until SIGTERM) and its console in D/<node>/console.log, and
// succeeds only when every node answers DERO.GetInfo with testnet=true. down signals only pids recorded in nodes.json
// whose command line still names that node's data dir.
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
	Pid  int      `json:"pid"`
	Argv []string `json:"argv"`
	Env  []string `json:"env"`
}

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
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	switch args[0] {
	case "plan":
		plan, err := testnet.Plan(*dir, *nodes, *port)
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
		return up(*dir, *derod, *nodes, *port, *wait, stdout, stderr)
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

func up(dir, derod string, n, port, wait int, stdout, stderr io.Writer) int {
	plan, err := testnet.Plan(dir, n, port)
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
	for i := range recs {
		r := &recs[i]
		if err := os.MkdirAll(r.DataDir, 0o700); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		logf, err := os.OpenFile(filepath.Join(r.DataDir, "console.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		cmd := exec.Command("nice", append([]string{"-n", "15", derod}, r.Argv...)...)
		cmd.Dir = r.DataDir // the plan passes --log-dir (derod's default log is next to its binary, shared by all nodes)
		cmd.Env = append(os.Environ(), r.Env...)
		cmd.Stdin = nil // /dev/null: derod's console reads EOF and waits for SIGTERM
		cmd.Stdout, cmd.Stderr = logf, logf
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			fmt.Fprintln(stderr, err)
			logf.Close()
			return 1
		}
		logf.Close()
		r.Pid = cmd.Process.Pid
		go cmd.Wait() // reap
	}
	b, err := json.MarshalIndent(recs, "", " ")
	if err != nil { // R34 close (error-paths DF-3cab0f7c17): never write an empty state file
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.WriteFile(statePath(dir), b, 0o600); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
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
			return 3
		}
		time.Sleep(time.Second)
	}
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
