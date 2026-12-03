// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

// Command nodehealth is a one-shot derod health check that needs no miner (r24 getworkops, B35 ops).
//
//	go run ./tools/nodehealth                       # 127.0.0.1:10102; one line; exit 0 healthy, 1 unhealthy, 2 no answer
//	go run ./tools/nodehealth --json --rpc=127.0.0.1:10102 --max-tip-age=180 --min-peers=1
//
// It reads DERO.GetSyncInfo (r21+): the node's own sync verdict (synced/syncing/stalled/isolated), the TIP BLOCK's age,
// lag against the peers' median, peer counts, recovered panics and which side of the HF3 split it follows. A node
// without GetSyncInfo is read through DERO.GetInfo plus DERO.GetLastBlockHeader, and the tip age is computed from the
// tip block's own timestamp, never from GetInfo's averageblocktime50 or target_height: those said "OK" while a node
// was 40 days behind (memory dero-getinfo-cannot-show-lag).
//
// Every request carries Content-Type: application/json: derod answers a JSON-RPC POST without it with HTTP 415 and an
// EMPTY body (2026-11-02, backlog B38; r24 verify: curl without the header gets 415, 0 bytes), which this tool reports
// as such instead of as a JSON error.
//
// Unhealthy (exit 1) when: status is not "synced", the tip is older than --max-tip-age, fewer than --min-peers peers,
// or the chain fingerprint is not the v3 (upgraded) chain. Read-only: it never changes the node.
//
// R36 GT-B155: a node pruned above the HF3 height (node 2) stores no block at the fork height, so derod reports the
// fingerprint "unknown (no block stored at HF3 height)" and this tool called it UNHEALTHY on every run. That verdict
// now carries the tag UNKNOWN_PRUNED and stays a problem (the tool is strict, D-GT-77) unless --fork-ref=<reference
// node RPC> establishes the side: the node's prunedheight is above HF3, the reference's own fingerprint is v3, and
// both store the same block hash at topoheight prunedheight + FORK_REF_SETTLE (node2_check.py fork_side_ok, the same
// rule). Then the report carries the tag V3_BY_FORK_REF and the fingerprint is not a problem.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/deroproject/derohe/config"
)

// UNKNOWN_PRUNED_FPR is derod's verdict for a store without a block at the HF3 height
// (cmd/derod/rpc/rpc_dero_explorer.go classify_fingerprint).
const UNKNOWN_PRUNED_FPR = "unknown (no block stored at HF3 height)"
const TAG_UNKNOWN_PRUNED = "UNKNOWN_PRUNED"
const TAG_V3_BY_FORK_REF = "V3_BY_FORK_REF"
const FORK_REF_SETTLE = 8 // topoheights above the prune point (node2_check.py SETTLE)

type sync_info struct {
	Status          string  `json:"status"`
	Reason          string  `json:"reason"`
	Height          int64   `json:"height"`
	TopoHeight      int64   `json:"topoheight"`
	TipAgeSeconds   float64 `json:"tip_age_seconds"`
	LagBlocks       int64   `json:"lag_blocks"`
	PeersIncoming   uint64  `json:"peers_incoming"`
	PeersOutgoing   uint64  `json:"peers_outgoing"`
	RecoveredPanics uint64  `json:"recovered_panics_total"`
	RPCRecovered    uint64  `json:"rpc_recovered_panics_total"`
	UptimeSeconds   int64   `json:"uptime_seconds"`
	Version         string  `json:"version"`
	Fingerprint     string  `json:"chain_fingerprint"`
	StaleWork       bool    `json:"mining_work_would_be_stale"`
}

type get_info struct {
	Height   int64  `json:"height"`
	Topo     int64  `json:"topoheight"`
	Pruned   int64  `json:"prunedheight"`
	In       uint64 `json:"incoming_connections_count"`
	Out      uint64 `json:"outgoing_connections_count"`
	Uptime   int64  `json:"uptime"`
	Version  string `json:"version"`
	Testnet  bool   `json:"testnet"`
	TopBlock string `json:"top_block_hash"`
}

type last_header struct {
	BlockHeader struct {
		Height    int64  `json:"height"`
		Timestamp uint64 `json:"timestamp"` // ms
	} `json:"block_header"`
}

// Report is what the tool prints (--json) and judges.
type Report struct {
	Healthy  bool      `json:"healthy"`
	Problems []string  `json:"problems"`
	Tags     []string  `json:"tags"`
	ForkRef  *forkRef  `json:"fork_ref,omitempty"`
	Source   string    `json:"source"` // GetSyncInfo | GetInfo+GetLastBlockHeader
	Info     sync_info `json:"node"`
	RPC      string    `json:"rpc"`
	Checked  string    `json:"checked_at"`
}

type rpc_error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ErrEmpty: derod answered with no body (the B38 symptom when Content-Type is missing is HTTP 415 with 0 bytes; r24 verify).
var ErrEmpty = fmt.Errorf("empty reply (derod answers a JSON-RPC POST without Content-Type: application/json with HTTP 415 and no body, B38)")

type caller struct {
	url    string
	client *http.Client
}

func (c caller) call(method string, out interface{}) (rerr *rpc_error, err error) {
	return c.callp(method, nil, out)
}

func (c caller) callp(method string, params interface{}, out interface{}) (rerr *rpc_error, err error) {
	m := map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": method}
	if params != nil {
		m["params"] = params
	}
	body, _ := json.Marshal(m)
	req, err := http.NewRequest("POST", c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, ErrEmpty
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *rpc_error      `json:"error"`
	}
	if err = json.Unmarshal(b, &env); err != nil {
		return nil, fmt.Errorf("%s: not JSON-RPC (%v)", method, err)
	}
	if env.Error != nil {
		return env.Error, nil
	}
	if len(env.Result) == 0 {
		return nil, fmt.Errorf("%s: no result", method)
	}
	return nil, json.Unmarshal(env.Result, out)
}

// read gets the node's state: GetSyncInfo, or the GetInfo + tip-header fallback when the method does not exist.
func read(c caller, now time.Time) (si sync_info, source string, err error) {
	rerr, err := c.call("DERO.GetSyncInfo", &si)
	if err != nil {
		return si, "", err
	}
	if rerr == nil {
		return si, "GetSyncInfo", nil
	}
	if rerr.Code != -32601 { // anything but "no such method" is a real failure
		return si, "", fmt.Errorf("DERO.GetSyncInfo: %d %s", rerr.Code, rerr.Message)
	}
	var gi get_info
	var lh last_header
	if rerr, err = c.call("DERO.GetInfo", &gi); err != nil || rerr != nil {
		return si, "", fmt.Errorf("DERO.GetInfo: %v %v", err, rerr)
	}
	if rerr, err = c.call("DERO.GetLastBlockHeader", &lh); err != nil || rerr != nil {
		return si, "", fmt.Errorf("DERO.GetLastBlockHeader: %v %v", err, rerr)
	}
	si = sync_info{Status: "unknown", Reason: "node has no DERO.GetSyncInfo; lag against peers not available",
		Height: gi.Height, TopoHeight: gi.Topo, PeersIncoming: gi.In, PeersOutgoing: gi.Out, UptimeSeconds: gi.Uptime,
		Version: gi.Version}
	si.TipAgeSeconds = float64(now.UnixMilli()-int64(lh.BlockHeader.Timestamp)) / 1000
	return si, "GetInfo+GetLastBlockHeader", nil
}

type limits struct {
	MaxTipAge float64
	MinPeers  uint64
}

// forkRef is the evidence --fork-ref reads (counts, heights and 12-hex prefixes only).
type forkRef struct {
	PrunedHeight   int64  `json:"prunedheight"`
	RefFingerprint string `json:"ref_fingerprint"`
	Topo           int64  `json:"topoheight"`
	Hash12         string `json:"hash12"`
	RefHash12      string `json:"ref_hash12"`
	SameBlock      bool   `json:"same_block"`
	Err            string `json:"error,omitempty"`
}

// fork_side_ok: the v3 side established by agreement with a reference node (see the package comment). Pure.
func fork_side_ok(fpr string, fr *forkRef, hf3 int64) bool {
	if fpr != UNKNOWN_PRUNED_FPR || fr == nil || fr.Err != "" {
		return false
	}
	return fr.PrunedHeight > hf3 && strings.HasPrefix(fr.RefFingerprint, "v3") && fr.SameBlock
}

type block_header_by_topo struct {
	BlockHeader struct {
		Hash string `json:"hash"`
	} `json:"block_header"`
}

func hash12(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// read_fork_ref reads the node's prune point, the reference's fingerprint and both block hashes at one topoheight.
func read_fork_ref(node, ref caller) *forkRef {
	fr := &forkRef{}
	var gi get_info
	var rs sync_info
	var a, b block_header_by_topo
	if rerr, err := node.call("DERO.GetInfo", &gi); err != nil || rerr != nil {
		fr.Err = fmt.Sprintf("node GetInfo: %v %v", err, rerr)
		return fr
	}
	fr.PrunedHeight, fr.Topo = gi.Pruned, gi.Pruned+FORK_REF_SETTLE
	if rerr, err := ref.call("DERO.GetSyncInfo", &rs); err != nil || rerr != nil {
		fr.Err = fmt.Sprintf("reference GetSyncInfo: %v %v", err, rerr)
		return fr
	}
	fr.RefFingerprint = rs.Fingerprint
	p := map[string]int64{"topoheight": fr.Topo}
	if rerr, err := node.callp("DERO.GetBlockHeaderByTopoHeight", p, &a); err != nil || rerr != nil {
		fr.Err = fmt.Sprintf("node header at %d: %v %v", fr.Topo, err, rerr)
		return fr
	}
	if rerr, err := ref.callp("DERO.GetBlockHeaderByTopoHeight", p, &b); err != nil || rerr != nil {
		fr.Err = fmt.Sprintf("reference header at %d: %v %v", fr.Topo, err, rerr)
		return fr
	}
	fr.Hash12, fr.RefHash12 = hash12(a.BlockHeader.Hash), hash12(b.BlockHeader.Hash)
	fr.SameBlock = a.BlockHeader.Hash != "" && a.BlockHeader.Hash == b.BlockHeader.Hash
	return fr
}

// tags_of: UNKNOWN_PRUNED for that verdict, V3_BY_FORK_REF when the reference established the side. Pure.
func tags_of(si sync_info, fr *forkRef, hf3 int64) []string {
	tags := []string{}
	if si.Fingerprint == UNKNOWN_PRUNED_FPR {
		tags = append(tags, TAG_UNKNOWN_PRUNED)
		if fork_side_ok(si.Fingerprint, fr, hf3) {
			tags = append(tags, TAG_V3_BY_FORK_REF)
		}
	}
	return tags
}

// judge lists what is wrong. A fallback read (status "unknown") is judged on tip age and peers only.
func judge(si sync_info, source string, l limits) (problems []string) {
	return judge_ref(si, source, l, nil, config.Mainnet.MAJOR_HF3_HEIGHT)
}

// judge_ref is judge with the --fork-ref evidence (nil: none given).
func judge_ref(si sync_info, source string, l limits, fr *forkRef, hf3 int64) (problems []string) {
	if source == "GetSyncInfo" && si.Status != "synced" {
		problems = append(problems, fmt.Sprintf("status %s: %s", si.Status, si.Reason))
	}
	if si.TipAgeSeconds > l.MaxTipAge {
		problems = append(problems, fmt.Sprintf("tip block is %.0f s old (limit %.0f s)", si.TipAgeSeconds, l.MaxTipAge))
	}
	if peers := si.PeersIncoming + si.PeersOutgoing; peers < l.MinPeers {
		problems = append(problems, fmt.Sprintf("%d peers (limit %d)", peers, l.MinPeers))
	}
	switch {
	case si.Fingerprint == "" || strings.HasPrefix(si.Fingerprint, "v3"):
	case fork_side_ok(si.Fingerprint, fr, hf3):
	case si.Fingerprint == UNKNOWN_PRUNED_FPR && fr == nil:
		problems = append(problems, "chain fingerprint "+TAG_UNKNOWN_PRUNED+" (store pruned above HF3): pass --fork-ref=<reference node rpc> to establish the side")
	case si.Fingerprint == UNKNOWN_PRUNED_FPR:
		why := fr.Err
		if why == "" {
			why = fmt.Sprintf("prunedheight %d, reference fingerprint %q, same block at %d: %v", fr.PrunedHeight, fr.RefFingerprint, fr.Topo, fr.SameBlock)
		}
		problems = append(problems, "chain fingerprint "+TAG_UNKNOWN_PRUNED+" not established by --fork-ref ("+why+")")
	default:
		problems = append(problems, "chain fingerprint "+si.Fingerprint+" (not the v3 upgraded chain)")
	}
	return
}

func line(r Report) string {
	s := r.Info
	head := "OK"
	if !r.Healthy {
		head = "UNHEALTHY"
	}
	out := fmt.Sprintf("%s status=%s height=%d topo=%d tip_age=%.1fs lag=%d peers_out=%d peers_in=%d panics=%d/%d uptime=%ds version=%s source=%s",
		head, s.Status, s.Height, s.TopoHeight, s.TipAgeSeconds, s.LagBlocks, s.PeersOutgoing, s.PeersIncoming,
		s.RecoveredPanics, s.RPCRecovered, s.UptimeSeconds, s.Version, r.Source)
	if len(r.Tags) > 0 {
		out += " tags=" + strings.Join(r.Tags, ",")
	}
	if len(r.Problems) > 0 {
		out += " problems=" + fmt.Sprintf("%q", strings.Join(r.Problems, "; "))
	}
	return out
}

func run(args []string, out, errw io.Writer, now func() time.Time) int {
	fs := flag.NewFlagSet("nodehealth", flag.ContinueOnError)
	fs.SetOutput(errw)
	addr := fs.String("rpc", "127.0.0.1:10102", "derod --rpc-bind address (host:port) or a full http URL")
	var l limits
	fs.Float64Var(&l.MaxTipAge, "max-tip-age", 180, "seconds; 10 block times (a 300 s gap has probability ~e^-16.7)")
	fs.Uint64Var(&l.MinPeers, "min-peers", 1, "minimum handshaken peers (in + out)")
	timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout")
	as_json := fs.Bool("json", false, "print the full report as JSON")
	fork_ref := fs.String("fork-ref", "", "R36: reference node RPC (host:port or URL) that establishes the v3 side of a store pruned above HF3 (UNKNOWN_PRUNED)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	client := &http.Client{Timeout: *timeout}
	node := caller{url: rpc_url(*addr), client: client}
	t := now()
	si, source, err := read(node, t)
	if err != nil {
		fmt.Fprintln(out, "DOWN", err)
		return 2
	}
	r := Report{Source: source, Info: si, RPC: *addr, Checked: t.UTC().Format(time.RFC3339)}
	if *fork_ref != "" && si.Fingerprint == UNKNOWN_PRUNED_FPR {
		r.ForkRef = read_fork_ref(node, caller{url: rpc_url(*fork_ref), client: client})
	}
	hf3 := config.Mainnet.MAJOR_HF3_HEIGHT
	r.Tags = tags_of(si, r.ForkRef, hf3)
	r.Problems = append([]string{}, judge_ref(si, source, l, r.ForkRef, hf3)...) // [] not null in --json
	r.Healthy = len(r.Problems) == 0
	if *as_json {
		e := json.NewEncoder(out)
		e.SetIndent("", " ")
		e.Encode(r)
	} else {
		fmt.Fprintln(out, line(r))
	}
	if !r.Healthy {
		return 1
	}
	return 0
}

func rpc_url(addr string) string {
	if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		return "http://" + addr + "/json_rpc"
	}
	return addr
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now)) }
