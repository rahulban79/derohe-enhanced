// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package p2p

// r36 (class CL-STATEROOT, GT-B131 / B368; NON-CONSENSUS, observe only): a K-of-N peer state-hash agreement check.
//
// Fastsync trusts one peer's state snapshot: the state-hash check of the bootstrap is an empty ToDo
// (chain_bootstrap.go "whatever datastore we have written, its state hash must match") and no block commits a
// verified state root (gametheory/research/r36/stateroot-disclosure.md). Every peer already advertises the state hash
// at its top with its topoheight in each handshake and ping (Common_Struct StateHash / TopoHeight, common.go
// fill_common). So once a minute this node compares its own state hash with that of every peer at exactly its own
// topoheight: on one chain they are equal, and a node bootstrapped from a lying snapshot differs from every honest
// peer at every later height. The result is exported (p2p_state_hash_agree_peers, p2p_state_hash_disagree_peers,
// p2p_state_hash_minority 1 when at least STATE_AGREE_K peers disagree and they outnumber those that agree) and a
// warning is logged when the node enters the minority. Nothing is refused and no block is judged by it: it is the
// operator's signal to re-sync from other peers or compare with a second node (harness/kit/twonode_gate.py).

import (
	"sync/atomic"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/metrics"
)

// STATE_AGREE_K is the number of disagreeing peers at the node's own topoheight that, outnumbering the agreeing
// ones, puts the node in the minority (one peer alone can lie or be on a short fork).
const STATE_AGREE_K = 2

// peer_state is what one peer last advertised.
type peer_state struct {
	topo int64
	hash crypto.Hash
}

// state_agreement counts the peers at exactly our topoheight whose advertised state hash equals ours or differs
// (an all-zero hash is a peer that could not read its own state: not counted). minority as documented above. Pure.
func state_agreement(our_topo int64, ours crypto.Hash, peers []peer_state) (agree, disagree int, minority bool) {
	if ours.IsZero() {
		return 0, 0, false
	}
	for _, p := range peers {
		if p.topo != our_topo || p.hash.IsZero() {
			continue
		}
		if p.hash == ours {
			agree++
		} else {
			disagree++
		}
	}
	return agree, disagree, disagree >= STATE_AGREE_K && disagree > agree
}

var (
	state_agree_n, state_disagree_n, state_minority int64
	_                                               = metrics.Set.NewGauge("p2p_state_hash_agree_peers", func() float64 { return float64(atomic.LoadInt64(&state_agree_n)) })
	_                                               = metrics.Set.NewGauge("p2p_state_hash_disagree_peers", func() float64 { return float64(atomic.LoadInt64(&state_disagree_n)) })
	_                                               = metrics.Set.NewGauge("p2p_state_hash_minority", func() float64 { return float64(atomic.LoadInt64(&state_minority)) })
)

// state_agreement_check is the periodic job (controller.go cron): reads our top state hash and the peers' last
// advertised ones, stores the counts, and logs once on entering the minority.
func state_agreement_check() {
	defer func() { recover() }() // the chain can be mid-bootstrap (common.go fill_common has the same caveat)
	if chain == nil {
		return
	}
	version, err := chain.ReadBlockSnapshotVersion(chain.Get_Top_ID())
	if err != nil {
		return
	}
	ours, err := chain.Load_Merkle_Hash(version)
	if err != nil {
		return
	}
	var peers []peer_state
	connection_map.Range(func(k, value interface{}) bool {
		v := value.(*Connection)
		if v.State.Load() != HANDSHAKE_PENDING {
			var h crypto.Hash
			copy(h[:], v.state_hash())
			peers = append(peers, peer_state{topo: v.TopoHeight.Load(), hash: h})
		}
		return true
	})
	agree, disagree, minority := state_agreement(chain.Load_TOPO_HEIGHT(), ours, peers)
	atomic.StoreInt64(&state_agree_n, int64(agree))
	atomic.StoreInt64(&state_disagree_n, int64(disagree))
	m := int64(0)
	if minority {
		m = 1
	}
	if atomic.SwapInt64(&state_minority, m) == 0 && m == 1 {
		logger.Info("WARNING: this node's state hash differs from the peers at its own topoheight (fastsync trusts one snapshot; re-sync from other peers or compare with a second node)", "agree", agree, "disagree", disagree, "our_statehash", ours)
	}
}
