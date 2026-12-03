// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

package p2p

import (
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/metrics"
	"github.com/deroproject/derohe/transaction"
	"github.com/deroproject/graviton"
)

//import "github.com/deroproject/derohe/errormsg"

//import "github.com/deroproject/derosuite/blockchain"

// we are expecting other side to have a heavier PoW chain
// this is for the case when the chain only moves in pruned state
// if after bootstraping the chain can continousky sync for few minutes, this means we have got the job done

type sync_progress struct {
	Step   uint
	Chunk  int64
	Height int64
}

var state sync_progress

func (connection *Connection) bootstrap_fail(msg error) {
	connection.logger.Error(msg, "Bootstrap failed")
	connection.exit()
}

func (connection *Connection) bootstrap_chain() error {
	defer handle_connection_panic(connection)
	var request ChangeList
	var response Changes
	var err error

	// peer's chain is only 110 height, so do not bootstrap
	if connection.TopoHeight.Load()-50-max_request_topoheights < 10 {
		connection.logger.Info("fastsync cannot be done as peer's chain has low height")
		connection.logger.Info("will do normal sync")
		connection.sync_chain()
		return nil
	}

	if state.Height == 0 {
		state.Height = connection.TopoHeight.Load()
		state.Step = 1
	}

	// we will request top 60 blocks
	ctopo := state.Height - 50 // last 50 blocks have to be synced, this syncing will help us detect error
	var topos []int64
	for i := ctopo - (max_request_topoheights - 1); i < ctopo; i++ {
		topos = append(topos, i)
	}

	connection.logger.Info("Bootstrap Initiated")

	for i := range topos {
		request.TopoHeights = append(request.TopoHeights, topos[i])
	}

	fill_common(&request.Common) // fill common info
	if err = connection.call("Peer.ChangeSet", request, &response); err != nil {
		return err
	}
	// we have a response, see if its valid and try to add to get the blocks
	connection.logger.V(1).Info("changeset received", "keycount", response.KeyCount, "sccount", response.SCKeyCount)

	commit_version := uint64(0)

	{ // fetch and commit balance tree

		chunksize := int64(640)
		chunks_estm := response.KeyCount / chunksize
		chunks := int64(1) // chunks need to be in power of 2
		path_length := 0
		for chunks < chunks_estm {
			chunks = chunks * 2
			path_length++
		}

		if chunks < 2 {
			chunks = 2
			path_length = 1
		}

		total_keys := 0

		if state.Step < 2 {
			// fetched with BOOTSTRAP_DEPTH requests in flight (bootstrap_pipeline.go); written and committed one chunk at
			// a time, in order, exactly as before
			start := state.Chunk
			err = connection.bootstrap_sections(int(chunks-start), bootstrap_depth(), func(k int) Request_Tree_Section_Struct {
				return Request_Tree_Section_Struct{Topo: request.TopoHeights[0], TreeName: []byte(config.BALANCE_TREE), Section: section_path(start + int64(k)), SectionLength: uint64(path_length)}
			}, func(k int, ts_response *Response_Tree_Section_Struct) error {
				i := start + int64(k)
				// now we must write all the state changes to gravition
				var balance_tree *graviton.Tree
				if ss, err := chain.Store.Balance_store.LoadSnapshot(0); err != nil {
					panic(err)
				} else if balance_tree, err = ss.GetTree(config.BALANCE_TREE); err != nil {
					panic(err)
				}

				if err := apply_section(section_path(i), uint64(path_length), ts_response, func(k, v []byte) { balance_tree.Put(k, v) }); err != nil {
					return err
				}
				total_keys += len(ts_response.Keys)

				var err error
				commit_version, err = graviton.Commit(balance_tree)
				if err != nil {
					panic(err)
				}
				state.Chunk = i + 1 // committed: a resumed bootstrap continues after it
				connection.logger.Info("Bootstrap in progress(step1)", "percent", float32(i*100)/float32(chunks))
				return nil
			})
			if err != nil {
				return err
			}
			state.Step = 2
			state.Chunk = 0
		}
	}

	{ // fetch and commit SC tree
		chunksize := int64(640)
		chunks_estm := response.SCKeyCount / chunksize
		chunks := int64(1) // chunks need to be in power of 2
		path_length := 0
		for chunks < chunks_estm {
			chunks = chunks * 2
			path_length++
		}

		if chunks < 2 {
			chunks = 2
			path_length = 1
		}

		total_keys := 0

		for i := state.Chunk; i < chunks; i++ {
			state.Chunk = i
			section := section_path(i)
			ts_request := Request_Tree_Section_Struct{Topo: request.TopoHeights[0], TreeName: []byte(config.SC_META), Section: section, SectionLength: uint64(path_length)}
			var ts_response Response_Tree_Section_Struct
			fill_common(&ts_request.Common)
			if err = connection.call("Peer.TreeSection", ts_request, &ts_response); err != nil {
				bootstrap_failed()
				return err
			}
			if err = section_check(section, uint64(path_length), &ts_response); err != nil {
				bootstrap_failed()
				return err
			}
			// now we must write all the state changes to gravition
			var changed_trees []*graviton.Tree
			var sc_tree *graviton.Tree
			ss, err := chain.Store.Balance_store.LoadSnapshot(0)
			if err != nil {
				panic(err)
			} else if sc_tree, err = ss.GetTree(config.SC_META); err != nil {
				panic(err)
			}

			// every SC's own tree is fetched with depth requests in flight and written in key order
			depth := bootstrap_depth()
			err = connection.bootstrap_sections(len(ts_response.Keys), depth, func(j int) Request_Tree_Section_Struct {
				return Request_Tree_Section_Struct{Topo: request.TopoHeights[0], TreeName: ts_response.Keys[j], Section: section, SectionLength: uint64(0)}
			}, func(j int, sc_response *Response_Tree_Section_Struct) error {
				sc_tree.Put(ts_response.Keys[j], ts_response.Values[j])

				var sc_data_tree *graviton.Tree
				var err error
				if sc_data_tree, err = ss.GetTree(string(ts_response.Keys[j])); err != nil {
					panic(err)
				} else if sc_response.KeyCount < 4096 { // whole tree (path 0): only the key/value pairing is checked
					if err = apply_section(section, 0, sc_response, func(k, v []byte) { sc_data_tree.Put(k, v) }); err != nil {
						return err
					}
				} else { // tree is a huge tree, get it in chunks
					sc_chunks_estm := sc_response.KeyCount / chunksize
					sc_chunks := int64(1) // chunks need to be in power of 2
					sc_path_length := 0
					for sc_chunks < sc_chunks_estm {
						sc_chunks = sc_chunks * 2
						sc_path_length++
					}

					if sc_chunks < 2 {
						sc_chunks = 2
						sc_path_length = 1
					}

					// nested inside the SC pipeline: nested_depth keeps the total in flight below the peer's cap
					err = connection.bootstrap_sections(int(sc_chunks), nested_depth(depth), func(k int) Request_Tree_Section_Struct {
						return Request_Tree_Section_Struct{Topo: request.TopoHeights[0], TreeName: ts_response.Keys[j], Section: section_path(int64(k)), SectionLength: uint64(sc_path_length)}
					}, func(k int, sc_ts_response *Response_Tree_Section_Struct) error {
						return apply_section(section_path(int64(k)), uint64(sc_path_length), sc_ts_response, func(k, v []byte) { sc_data_tree.Put(k, v) })
					})
					if err != nil {
						return err
					}
				}
				changed_trees = append(changed_trees, sc_data_tree)
				return nil
			})
			if err != nil {
				return err
			}

			total_keys += len(ts_response.Keys)
			changed_trees = append(changed_trees, sc_tree)
			commit_version, err = graviton.Commit(changed_trees...)
			if err != nil {
				panic(err)
			}
			connection.logger.Info("Bootstrap in progress(step 2)", "percent", float32(i*100)/float32(chunks))
		}
		_ = total_keys
	}

	// R36 GT-B131: the opt-in K-of-N tree-hash agreement (default off: DERO_FASTSYNC_AGREE unset returns nil at once).
	// It runs after both trees are committed and before any topo or block record is written, so a refused snapshot
	// never becomes a chain the node loads.
	if err = fastsync_agree_gate(connection, request.TopoHeights[0]); err != nil {
		bootstrap_failed()
		return err
	}

	t_topo := time.Now()
	fast := write_bootstrap_topo(&chain.Store.Topo_store, filepath.Join(globals.GetDataDirectory(), "topo.map"), request.TopoHeights[0], commit_version)
	chain.Store.Topo_store.Sync()
	connection.logger.Info("Bootstrap topo records written", "count", request.TopoHeights[0]+1, "prefill", fast, "took", time.Since(t_topo).String())

	for i := range response.CBlocks { // we must store the blocks

		var cbl block.Complete_Block // parse incoming block and deserialize it
		var bl block.Block
		// lets deserialize block first and see whether it is the requested object
		cbl.Bl = &bl
		err := bl.Deserialize(response.CBlocks[i].Block)
		if err != nil { // we have a block which could not be deserialized ban peer
			connection.logger.Error(err, "Error Incoming block could not be deserialised.")
			connection.exit()
			return nil
		}

		// give the chain some more time to respond
		connection.LastObjectRequestTime.Store(time.Now().Unix())

		if i == 0 { // whatever datastore we have written, its state hash must match
			// ToDo (upstream). R36 GT-B131: checked before this loop, when DERO_FASTSYNC_AGREE is set (fastsync_agree_gate);
			// blocks commit no state root, so the check is agreement among peers, never a proof
		}

		// complete the txs
		for j := range response.CBlocks[i].Txs {
			var tx transaction.Transaction
			err = deserialize_tx(&tx, response.CBlocks[i].Txs[j])
			if err != nil { // we have a tx which could not be deserialized ban peer
				connection.logger.Error(err, "Error Incoming TX could not be deserialized")
				connection.exit()
				return nil
			}
			if bl.Tx_hashes[j] != tx.GetHash() {
				connection.logger.Error(err, "Error Incoming TX has mismatch.")
				connection.exit()
				return nil
			}

			cbl.Txs = append(cbl.Txs, &tx)
		}

		{ // first lets save all the txs, together with their link to this block as height
			for i := 0; i < len(cbl.Txs); i++ {
				if err = chain.Store.Block_tx_store.WriteTX(bl.Tx_hashes[i], cbl.Txs[i].Serialize()); err != nil {
					panic(err)
				}
			}
		}

		diff := new(big.Int)
		if _, ok := diff.SetString(response.CBlocks[i].Difficulty, 10); !ok { // if Cumulative_Difficulty could not be parsed, kill connection
			connection.logger.Error(fmt.Errorf("Could not Parse Difficulty in common"), "", "diff", response.CBlocks[i].Difficulty)
			connection.exit()
			return nil
		}

		// now we must write all the state changes to gravition

		var ss *graviton.Snapshot
		if ss, err = chain.Store.Balance_store.LoadSnapshot(0); err != nil {
			panic(err)
		}

		/*if len(response.CBlocks[i].Keys) != len(response.CBlocks[i].Values) {
			rlog.Warnf("Incoming Key count %d value count %d \"%s\" ", len(response.CBlocks[i].Keys), len(response.CBlocks[i].Values), globals.CTXString(connection.logger))
			connection.exit()
			return
		}*/

		write_count := 0
		commit_version := ss.GetVersion()
		if i != 0 {

			var changed_trees []*graviton.Tree

			for _, change := range response.CBlocks[i].Changes {
				var tree *graviton.Tree
				if tree, err = ss.GetTree(string(change.TreeName)); err != nil {
					panic(err)
				}

				for j := range change.Keys {
					tree.Put(change.Keys[j], change.Values[j])
					write_count++
				}
				changed_trees = append(changed_trees, tree)
			}
			commit_version, err = graviton.Commit(changed_trees...)
			if err != nil {
				panic(err)
			}
		}

		if err = chain.Store.Block_tx_store.WriteBlock(bl.GetHash(), bl.Serialize(), diff, commit_version, bl.Height); err != nil {
			panic(fmt.Sprintf("error while writing block"))
		}

		connection.logger.V(2).Info("Writing version", "topoheight", request.TopoHeights[i], "keycount", write_count, "commit version ", commit_version)

		chain.Store.Topo_store.Write(request.TopoHeights[i], bl.GetHash(), commit_version, int64(bl.Height)) // commit everything
	}

	connection.logger.Info("Bootstrap completed successfully.")
	// load the chain from the disk
	chain.Initialise_Chain_From_DB()
	chain.Sync = true
	return nil
}

// ---------------------------------------------------------------------------------------------------------------------
// R36 GT-B131 (child rft; R35-GT6): an opt-in K-of-N peer agreement on the bootstrapped state's tree hash. Not a
// consensus path: it decides only whether THIS node accepts a fastsync snapshot, never which blocks are valid.
//
// Why: blocks commit no state root (block.go Proof is serialized and never checked) and the fastsync state-hash check
// above is an upstream ToDo, so a fastsync node trusts its balance and SC trees to the one peer that served them.
//
// What: with DERO_FASTSYNC_AGREE="K/N" (or "K", N = K), after the trees are committed the node asks up to N connected
// peers on distinct hosts (the serving peer first) for the tree hash at the bootstrap topoheight, through a tree probe
// (a Peer.TreeSection request of TREE_PROBE_BITS section bits, which no bootstrap ever sends), and accepts the snapshot
// only when at least K of them answer the node's own hash. A peer that answers a zero hash abstains (an upstream peer
// fills no StateHash), a different hash is a dissent. Fail closed: a malformed value, an unreadable local hash or fewer
// than K matches refuses the bootstrap before the topo and block records are written.
// Stated limit: only peers running this build answer the probe, so with stock peers only the guard refuses every
// snapshot; it is meant for operators who run several of their own nodes. Default (unset): off, behaviour unchanged.
const FASTSYNC_AGREE_ENV = "DERO_FASTSYNC_AGREE"
const FASTSYNC_AGREE_MAX_N = 16
const TREE_PROBE_BITS = 256

type fastsync_agree_cfg struct{ K, N int }

// parse_fastsync_agree: "" -> off; "K" or "K/N" with 1 <= K <= N <= FASTSYNC_AGREE_MAX_N; anything else is an error.
func parse_fastsync_agree(v string) (cfg fastsync_agree_cfg, enabled bool, err error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return cfg, false, nil
	}
	ks, ns, has_n := strings.Cut(v, "/")
	if cfg.K, err = strconv.Atoi(strings.TrimSpace(ks)); err != nil {
		return cfg, true, fmt.Errorf("%s=%q: K is not a number", FASTSYNC_AGREE_ENV, v)
	}
	cfg.N = cfg.K
	if has_n {
		if cfg.N, err = strconv.Atoi(strings.TrimSpace(ns)); err != nil {
			return cfg, true, fmt.Errorf("%s=%q: N is not a number", FASTSYNC_AGREE_ENV, v)
		}
	}
	if cfg.K < 1 || cfg.N < cfg.K || cfg.N > FASTSYNC_AGREE_MAX_N {
		return cfg, true, fmt.Errorf("%s=%q: need 1 <= K <= N <= %d", FASTSYNC_AGREE_ENV, v, FASTSYNC_AGREE_MAX_N)
	}
	return cfg, true, nil
}

// tree_vote is one peer's answer to the tree probe.
type tree_vote struct {
	Host string
	Hash [32]byte
	Err  error
}

// tree_agreement counts the votes, one per host (the first answer of a host counts): matched = the local hash,
// dissent = another non-zero hash, abstain = a zero hash or an error. ok only when matched >= k. Pure.
func tree_agreement(local [32]byte, votes []tree_vote, k int) (matched, dissent, abstain int, ok bool) {
	seen := map[string]bool{}
	var zero [32]byte
	for _, v := range votes {
		if v.Host == "" || seen[v.Host] {
			continue
		}
		seen[v.Host] = true
		switch {
		case v.Err != nil || v.Hash == zero:
			abstain++
		case v.Hash == local:
			matched++
		default:
			dissent++
		}
	}
	return matched, dissent, abstain, matched >= k && local != zero
}

// is_tree_probe: the request shape of the probe (a bootstrap's section bits are log2 of its chunk count, far below).
func is_tree_probe(r Request_Tree_Section_Struct) bool {
	return r.SectionLength == TREE_PROBE_BITS && len(r.Section) >= TREE_PROBE_BITS/8 && string(r.TreeName) == config.BALANCE_TREE
}

// fill_tree_probe_hash is the serving side (rpc_treesection.go): a probe is answered with the state hash at the
// requested topo's version (the same balance ^ SC-meta hash every Common carries for the top). Any other request is
// served exactly as before (StateHash stays zero).
func fill_tree_probe_hash(r Request_Tree_Section_Struct, resp *Response_Tree_Section_Struct, version uint64) {
	if !is_tree_probe(r) {
		return
	}
	if h, err := chain.Load_Merkle_Hash(version); err == nil {
		resp.StateHash = h
	}
}

// ask_tree_hash sends the probe to one peer (a test replaces it with in-process fake peers).
var ask_tree_hash = func(c *Connection, topo int64) ([32]byte, error) {
	req := Request_Tree_Section_Struct{Topo: topo, TreeName: []byte(config.BALANCE_TREE), Section: make([]byte, TREE_PROBE_BITS/8), SectionLength: TREE_PROBE_BITS}
	var resp Response_Tree_Section_Struct
	fill_common(&req.Common)
	if err := c.call("Peer.TreeSection", req, &resp); err != nil {
		return [32]byte{}, err
	}
	return resp.StateHash, nil
}

// agree_peers: the serving peer first, then the other handshaken peers ordered by host, at most n distinct hosts.
var agree_peers = func(boot *Connection, n int) (out []*Connection) {
	hosts := map[string]bool{}
	add := func(c *Connection) {
		if h := Address(c); h != "" && !hosts[h] && len(out) < n {
			hosts[h] = true
			out = append(out, c)
		}
	}
	add(boot)
	var rest []*Connection
	for _, c := range UniqueConnections() {
		rest = append(rest, c)
	}
	sort.Slice(rest, func(i, j int) bool { return Address(rest[i]) < Address(rest[j]) })
	for _, c := range rest {
		add(c)
	}
	return
}

// local_state_hash is the bootstrapped store's tree hash (the latest committed snapshot: both trees were just committed).
var local_state_hash = func() ([32]byte, error) {
	ss, err := chain.Store.Balance_store.LoadSnapshot(0)
	if err != nil {
		return [32]byte{}, err
	}
	return chain.Load_Merkle_Hash(ss.GetVersion())
}

// fastsync_agree_check decides one snapshot under env value v (see the block comment). nil = accepted or guard off.
func fastsync_agree_check(boot *Connection, topo int64, v string) error {
	cfg, enabled, err := parse_fastsync_agree(v)
	if !enabled {
		return nil
	}
	if err != nil {
		return err
	}
	local, err := local_state_hash()
	if err != nil {
		return fmt.Errorf("fastsync agreement: the bootstrapped tree hash cannot be read: %w", err)
	}
	var votes []tree_vote
	for _, c := range agree_peers(boot, cfg.N) {
		h, e := ask_tree_hash(c, topo)
		votes = append(votes, tree_vote{Host: Address(c), Hash: h, Err: e})
	}
	matched, dissent, abstain, ok := tree_agreement(local, votes, cfg.K)
	metrics_fastsync_agree(ok)
	if !ok {
		return fmt.Errorf("fastsync agreement refused at topo %d: %d of %d asked hosts serve our tree hash (need %d; %d dissent, %d abstain); the store holds the refused snapshot's trees: wipe the datadir before another fastsync", topo, matched, len(votes), cfg.K, dissent, abstain)
	}
	logger.Info("fastsync agreement", "topo", topo, "matched", matched, "asked", len(votes), "need", cfg.K, "dissent", dissent)
	return nil
}

func metrics_fastsync_agree(ok bool) {
	verdict := "refused"
	if ok {
		verdict = "accepted"
	}
	metrics.Set.GetOrCreateCounter(`p2p_fastsync_agreement_total{verdict="` + verdict + `"}`).Inc()
}

// fastsync_agree_gate is the call site's form: the environment read here, once per bootstrap.
func fastsync_agree_gate(boot *Connection, topo int64) error {
	return fastsync_agree_check(boot, topo, os.Getenv(FASTSYNC_AGREE_ENV))
}
