// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8

// Package testnet plans and checks an ISOLATED DERO testnet: N derod --testnet nodes on loopback that peer only with
// each other (R34 W34-11, CRIT-11, game-theory backlog GT-B2). Nothing here changes what a node computes (D-21): it
// only chooses derod's existing flags.
//
// Before R34 the testnet/ directory was empty and the playbooks' "testnet" network was an alias of the simulator
// (INF-P10). A plain `derod --testnet` is NOT isolated:
//   - with no --add-exclusive-node it dials the public testnet seed nodes (config.Testnet_seed_nodes, p2p/controller.go);
//   - its getwork default is 0.0.0.0:10100 (config.Testnet.GETWORK_Default_Port), the MAINNET getwork port, so on a
//     mining host either the bind fails next to the mainnet node, or a mainnet miner aimed at 127.0.0.1:10100 mines
//     this testnet while the mainnet node is down;
//   - its RPC default 127.0.0.1:40402 collides with any other testnet node on the host.
//
// Plan gives every node explicit loopback binds on ports away from every DERO default, --add-exclusive-node for each
// other node (a single node gets one closed loopback port, so exclusive mode still applies), and SKIP_SEED_NODES=1.
// Check refuses an argv that breaks any of those invariants.
//
// NTP (r34c GT-B55, INF-H11 residual): derod's p2p/timecheck.go queried public NTP servers (UDP 123) on every network.
// Env now also sets DERO_NTP_DISABLE=1, which a non-mainnet derod honours (p2p/timecheck.go ntp_disabled; mainnet
// ignores it), and Check requires it, so a planned node sends nothing to the internet.
package testnet

import (
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
)

// ports no planned node may use: mainnet getwork/p2p/rpc/wallet, the public-testnet defaults, the simulator and the
// upstream placeholders still found in old docs
var ReservedPorts = map[int]string{
	10100: "mainnet (and default testnet) getwork", 10101: "mainnet reserved", 10102: "mainnet RPC", 10103: "mainnet wallet RPC",
	11011: "mainnet p2p", 18089: "upstream placeholder", 20000: "upstream reserved",
	40400: "testnet default getwork", 40401: "testnet default p2p", 40402: "testnet default RPC", 40403: "testnet wallet RPC",
	9999: "simulator RPC default", 8080: "simulator HTTP default",
	// R35 GT-B135(c) (TN-08): node 2 on the same host, the shadow derod (moved to 4010x in R34) and the playbook sim chain
	20100: "node 2 getwork", 20101: "node 2 reserved", 20102: "node 2 RPC", 21011: "node 2 p2p",
	40100: "shadow derod getwork", 40102: "shadow derod RPC", 41011: "shadow derod p2p",
	47100: "playbook sim getwork", 47102: "playbook sim RPC", 47180: "playbook sim explorer",
}

// WalletRanges are the playbook wallet RPC blocks (playbooks/gtlib.py NETWORKS wallet_base: gt_playbook uses
// base+role index, gt_cycle base+50+i), reserved base..base+WalletSpan-1 (R35 GT-B135(c), TN-08).
var WalletRanges = map[int]string{47200: "sim wallets", 47600: "testnet wallets", 47800: "mainnet wallets"}

const WalletSpan = 100

func init() {
	for base, why := range WalletRanges {
		for p := base; p < base+WalletSpan; p++ {
			ReservedPorts[p] = why + " (playbook wallet RPC range)"
		}
	}
}

// port offsets inside one node's block of 10 ports
const (
	OffGetwork = 0
	OffP2P     = 1
	OffRPC     = 2
	OffSink    = 9 // never bound: the exclusive peer of a single-node plan
	Stride     = 10
	MaxNodes   = 8
)

// Node is one planned derod.
type Node struct {
	Name    string `json:"name"`
	DataDir string `json:"data_dir"`
	Getwork string `json:"getwork"`
	P2P     string `json:"p2p"`
	RPC     string `json:"rpc"`
	Sink    string `json:"-"`
	// Peers, when set, is this node's exclusive peer list (PlanStar); nil = every other node of the plan (Plan)
	Peers []string `json:"peers,omitempty"`
}

func hp(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }

// ForbiddenDir reports why dir may not hold a planned node's chain ("" when it may): it must be absolute, clean and
// must not sit in or under a directory named dero-data (the mainnet node's datadir on the operator's host) or
// node2/data (node 2's mainnet store).
func ForbiddenDir(dir string) string {
	if !filepath.IsAbs(dir) {
		return "data dir must be an absolute path"
	}
	if filepath.Clean(dir) != dir {
		return "data dir must be a clean path"
	}
	parts := strings.Split(dir, string(filepath.Separator))
	for i, part := range parts {
		if part == "dero-data" || part == ".dero" {
			return "data dir is inside a mainnet data directory (" + part + ")"
		}
		// R35 GT-B135(c) (verifier): node 2 on the same host keeps its live mainnet store in <persist>/node2/data
		if part == "node2" && i+1 < len(parts) && parts[i+1] == "data" {
			return "data dir is inside node 2's mainnet data directory (node2/data)"
		}
	}
	return ""
}

// Plan lays out n nodes under base, node i using ports first+10*i .. first+10*i+9.
func Plan(base string, n, first int) ([]Node, error) {
	if why := ForbiddenDir(base); why != "" {
		return nil, fmt.Errorf("%s: %q", why, base)
	}
	if n < 1 || n > MaxNodes {
		return nil, fmt.Errorf("nodes %d: want 1..%d", n, MaxNodes)
	}
	if first < 1024 || first+Stride*n > 65535 {
		return nil, fmt.Errorf("first port %d: the plan needs %d..%d inside 1024..65535", first, first, first+Stride*n-1)
	}
	for p := first; p < first+Stride*n; p++ {
		if why, ok := ReservedPorts[p]; ok {
			return nil, fmt.Errorf("port %d of the plan is reserved (%s): choose another first port", p, why)
		}
	}
	nodes := make([]Node, n)
	for i := range nodes {
		b := first + Stride*i
		nodes[i] = Node{Name: fmt.Sprintf("node%d", i), DataDir: filepath.Join(base, fmt.Sprintf("node%d", i)),
			Getwork: hp(b + OffGetwork), P2P: hp(b + OffP2P), RPC: hp(b + OffRPC), Sink: hp(b + OffSink)}
	}
	return nodes, nil
}

// R35 GT-B134 (measured 2026-11-25 on the first 3-node run): derod keeps ONE connection per remote IP
// (p2p connection_map is keyed by ParseIPNoError, the IP without the port), so on loopback, where every node is
// 127.0.0.1, a 3-node mesh peers only one pair: the third node "backs off" (controller.go connect_with_endpoint) and
// stays at height 0. PlanStar makes the hub the only dialer: node0 dials node1 on [::1] and node2 on 127.0.0.1, so
// the hub sees two distinct remote IPs and each leaf one; the leaves dial only their own never-bound sink port (exclusive
// mode stays on, so they dial nothing else) and accept the hub's inbound connection. Loopback has two addresses, so a
// star has at most 3 nodes.
func hp6(port int) string { return net.JoinHostPort("::1", strconv.Itoa(port)) }

const MaxStarNodes = 3

// PlanStar is Plan with the star topology above (2..3 nodes; node1's p2p binds [::1]).
func PlanStar(base string, n, first int) ([]Node, error) {
	if n < 2 || n > MaxStarNodes {
		return nil, fmt.Errorf("star nodes %d: want 2..%d (loopback has two addresses, 127.0.0.1 and ::1)", n, MaxStarNodes)
	}
	nodes, err := Plan(base, n, first)
	if err != nil {
		return nil, err
	}
	nodes[1].P2P = hp6(first + Stride + OffP2P)
	hub := []string{}
	for i := 1; i < n; i++ {
		hub = append(hub, nodes[i].P2P)
		nodes[i].Peers = []string{nodes[i].Sink}
	}
	nodes[0].Peers = hub
	return nodes, nil
}

// Argv is node i's derod command line (without the binary): exclusive peering with every other node of the plan.
func Argv(nodes []Node, i int) []string {
	n := nodes[i]
	a := []string{"--testnet", "--data-dir=" + n.DataDir, "--p2p-bind=" + n.P2P, "--rpc-bind=" + n.RPC,
		"--getwork-bind=" + n.Getwork, "--log-dir=" + n.DataDir, "--p2p-nat=off", "--min-peers=1", "--max-peers=" + strconv.Itoa(MaxNodes)}
	peers := 0
	if n.Peers != nil {
		for _, p := range n.Peers {
			a = append(a, "--add-exclusive-node="+p)
			peers++
		}
	} else {
		for j, o := range nodes {
			if j != i {
				a = append(a, "--add-exclusive-node="+o.P2P)
				peers++
			}
		}
	}
	if peers == 0 {
		a = append(a, "--add-exclusive-node="+n.Sink)
	}
	return a
}

// Env is the environment every planned node adds to its own.
func Env() []string { return []string{"SKIP_SEED_NODES=1", "DERO_NTP_DISABLE=1"} }

func flagValues(argv []string, name string) (vals []string, present bool) {
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == name:
			present = true
			if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "--") {
				vals = append(vals, argv[i+1])
				i++
			} else {
				vals = append(vals, "")
			}
		case strings.HasPrefix(a, name+"="):
			present = true
			vals = append(vals, strings.TrimPrefix(a, name+"="))
		}
	}
	return
}

func loopbackPort(addr string) (int, string) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, "not host:port"
	}
	ip := net.ParseIP(h)
	if ip == nil || !ip.IsLoopback() {
		return 0, "not a loopback IP"
	}
	port, err := strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 {
		return 0, "bad port"
	}
	if why, ok := ReservedPorts[port]; ok {
		return port, "reserved port (" + why + ")"
	}
	return port, ""
}

// Check returns every way argv/env would not be an isolated testnet node (empty: isolated). Pure.
func Check(argv, env []string) (problems []string) {
	bad := func(f string, a ...interface{}) { problems = append(problems, fmt.Sprintf(f, a...)) }
	if _, ok := flagValues(argv, "--testnet"); !ok {
		bad("--testnet missing: this would be a MAINNET node")
	}
	for _, f := range []string{"--simulator", "--sync-node", "--add-priority-node", "--socks-proxy", "--fastsync"} {
		if _, ok := flagValues(argv, f); ok {
			bad("%s is not allowed on an isolated node", f)
		}
	}
	dirs, _ := flagValues(argv, "--data-dir")
	if len(dirs) != 1 {
		bad("exactly one --data-dir required (got %d): the default is the working directory", len(dirs))
	} else if why := ForbiddenDir(dirs[0]); why != "" {
		bad("--data-dir %s", why)
	}
	for _, f := range []string{"--p2p-bind", "--rpc-bind", "--getwork-bind"} {
		v, _ := flagValues(argv, f)
		if len(v) != 1 {
			bad("exactly one %s required (the default is a DERO default port)", f)
			continue
		}
		if _, why := loopbackPort(v[0]); why != "" {
			bad("%s=%s: %s", f, v[0], why)
		}
	}
	ex, _ := flagValues(argv, "--add-exclusive-node")
	if len(ex) == 0 {
		bad("no --add-exclusive-node: derod would dial the public testnet seed nodes and its peer list")
	}
	for _, e := range ex {
		if _, why := loopbackPort(e); why != "" {
			bad("--add-exclusive-node=%s: %s", e, why)
		}
	}
	if nat, _ := flagValues(argv, "--p2p-nat"); len(nat) > 0 && nat[len(nat)-1] != "off" {
		bad("--p2p-nat=%s: router port mapping is not allowed", nat[len(nat)-1])
	}
	skip := false
	for _, e := range env {
		if strings.HasPrefix(e, "SKIP_SEED_NODES=") && strings.TrimPrefix(e, "SKIP_SEED_NODES=") != "" {
			skip = true
		}
	}
	if !skip {
		bad("SKIP_SEED_NODES not set in the environment")
	}
	ntp_off := false
	for _, e := range env {
		if e == "DERO_NTP_DISABLE=1" {
			ntp_off = true
		}
	}
	if !ntp_off {
		bad("DERO_NTP_DISABLE=1 not set in the environment: derod would query public NTP servers")
	}
	return
}
