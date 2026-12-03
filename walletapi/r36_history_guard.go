// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package walletapi

// r36 B418 (code review WX-5; wallet side, NON-CONSENSUS): the r35 bounded balance search (B302) answers an
// undecodable point with an error, but DecodeEncryptedBalance_SCID turns that error into 0, and the history sync
// (synchistory_block) and the balance sync (Sync_Wallet_Memory_With_Daemon_internal) used that 0 as a real balance:
// the previous balance failing gave an Incoming entry of the whole balance or a Coinbase entry of it, the current one
// failing gave a wrapped (about 2^64) Coinbase entry, a changed balance failing gave a phantom spend. Both paths now
// use DecodeEncryptedBalance_Checked and, on its error, book nothing: no entry of that block, no 0 balance, no
// NewBalance event. The block is not marked done, so a later sync retries it. Upstream searched without bound (and
// hung) instead; an undecodable DERO balance means a point above the whole supply bound, i.e. faulty or hostile
// daemon data, or value in this account that the supply formula does not show.

import (
	"fmt"
	"sync/atomic"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// history_undecodable counts the blocks (and balance updates) skipped because a balance was undecodable.
var history_undecodable uint64

// HistoryUndecodableCount reports how many history blocks or balance updates were skipped (r36 B418).
func HistoryUndecodableCount() uint64 { return atomic.LoadUint64(&history_undecodable) }

// history_skip_undecodable logs and counts a block of the history sync whose balances could not be decoded; the
// caller returns its result (nil: the sync goes on with the next block, and nothing of this one is booked).
func (w *Wallet_Memory) history_skip_undecodable(scid crypto.Hash, topo int64, which string, err error) error {
	atomic.AddUint64(&history_undecodable, 1)
	logger.Error(err, "history block skipped: balance could not be decoded (bounded search exhausted); no entry booked", "scid", scid.String(), "topo", topo, "balance", which)
	return nil
}

// balance_skip_undecodable: the live balance stays at its last decoded value, and the sync reports the error.
func (w *Wallet_Memory) balance_skip_undecodable(scid crypto.Hash, err error) error {
	atomic.AddUint64(&history_undecodable, 1)
	return fmt.Errorf("balance of scid %s not updated: %w", scid.String(), err)
}
