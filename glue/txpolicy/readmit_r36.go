// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package txpolicy

// R36 GT-B139 (child rft R35-GT14): node-local re-admission of a transaction whose only mined copy sits in a block the
// main chain does not execute (a side block, or a block a reorg dropped). Add_TX_To_Pool refuses every tx the block
// store already holds ("rejected Already mined in some block", blockchain.go:1338-1340) whether or not a main-chain
// block holds it, so such a tx could never re-enter this node's mempool: the partition scenario of R35
// (harness/gametheory/gt_testnet_scenarios.py partition) recorded tx_lost after the heal. blockchain/ is unchanged:
// the consensus rule ('Already mined' stays a refusal inside Add_TX_To_Pool, every block's txs are verified by the
// unchanged consensus code) is untouched; this only lets the node's OWN mempool take the tx again, after the same
// admission checks Add_TX_To_Pool makes after its store check (Readmitter.Readmit).
//
// Active only after SetReadmitter (derod calls it at startup: cmd/derod/readmit_r36.go, R36 M3): until then Admit
// behaves exactly as before. The Readmitter that reads the chain lives in cmd/derod (where harness/consensus_guard.py checks every blockchain/ read path);
// glue/ holds only the policy, so no guarded blockchain function is reachable from here.
// Rules: the refusal must be the 'Already mined' text; the Readmitter must find NO main-chain block holding the txid
// (an error there counts as 'held': never re-admit on a read failure); at most READMIT_MAX re-admissions of one txid
// per READMIT_WINDOW (a tx that keeps landing in side blocks cannot loop the mempool); then Readmit runs the checks and
// adds it. Any refusal returns the ORIGINAL error with the reason appended, so p2p scoring and pool_refused counting
// see the same class as before.

import (
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/metrics"
	"github.com/deroproject/derohe/transaction"
)

// Readmitter is the node side of a re-admission.
type Readmitter interface {
	// MainChainHolds reports whether a block the main chain executes holds txid (true on any read error).
	MainChainHolds(txid crypto.Hash) bool
	// Readmit runs Add_TX_To_Pool's checks that follow its store check and adds tx to the mempool.
	Readmit(tx *transaction.Transaction) error
}

const READMIT_MAX = 3
const READMIT_WINDOW = time.Hour

var already_mined = regexp.MustCompile(`rejected Already mined in some block`)

var (
	m_readmitted      = metrics.Set.NewCounter("tx_policy_side_readmitted_total")
	m_readmit_refused = metrics.Set.NewCounter("tx_policy_side_readmit_refused_total")
	m_readmit_main    = metrics.Set.NewCounter("tx_policy_side_readmit_main_chain_total")
	m_readmit_limited = metrics.Set.NewCounter("tx_policy_side_readmit_limited_total")
)

type readmit_state struct {
	sync.Mutex
	r    Readmitter
	seen map[crypto.Hash][]time.Time
	now  func() time.Time
}

var ra = &readmit_state{now: time.Now}

// SetReadmitter turns the side-block re-admission on (nil turns it off).
func SetReadmitter(r Readmitter) {
	ra.Lock()
	defer ra.Unlock()
	ra.r, ra.seen = r, map[crypto.Hash][]time.Time{}
}

// allow records one re-admission attempt of txid and reports whether it is within READMIT_MAX per READMIT_WINDOW.
func (s *readmit_state) allow(txid crypto.Hash) bool {
	s.Lock()
	defer s.Unlock()
	now := s.now()
	keep := s.seen[txid][:0]
	for _, t := range s.seen[txid] {
		if now.Sub(t) < READMIT_WINDOW {
			keep = append(keep, t)
		}
	}
	if len(keep) >= READMIT_MAX {
		s.seen[txid] = keep
		return false
	}
	if len(s.seen) >= NEG_MAX { // bounded memory: start over (a reset only lets a txid try again within the window)
		s.seen = map[crypto.Hash][]time.Time{}
	}
	s.seen[txid] = append(keep, now)
	return true
}

// readmit_side is applied to Add_TX_To_Pool's verdict err for tx: nil or any other refusal passes unchanged.
func readmit_side(tx *transaction.Transaction, err error) error {
	if err == nil || !already_mined.MatchString(err.Error()) {
		return err
	}
	ra.Lock()
	r := ra.r
	ra.Unlock()
	if r == nil {
		return err
	}
	txid := txid_of(tx)
	if r.MainChainHolds(txid) {
		m_readmit_main.Inc()
		return err
	}
	if !ra.allow(txid) {
		m_readmit_limited.Inc()
		return fmt.Errorf("%w; side-block re-admission limit %d per %s reached", err, READMIT_MAX, READMIT_WINDOW)
	}
	if e2 := r.Readmit(tx); e2 != nil {
		m_readmit_refused.Inc()
		return fmt.Errorf("%w; side-block re-admission refused: %s", err, e2)
	}
	m_readmitted.Inc()
	return nil
}
