// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package walletapi

// r36 (rft B297 / B309, classes CL-REG-IDENTITY and CL-DECODE-CANON; wallet side, NON-CONSENSUS):
//
//   - check_destination_keys: a transfer whose destination is an address string with key bytes that are not the
//     canonical encoding of the point they decode to is refused before any ring or proof work. The compressed
//     decoder accepts an x coordinate at or above P and decodes it, without an error, to the identity
//     (cryptography/bn256/changes.go marshal drops Unmarshal's error), so such an address names the identity
//     account, whose registration needs no secret (gametheory/research/r36/reg-identity-disclosure.md); a flag-byte
//     alias names the real key under a second spelling. The node's mempool already refuses the resulting
//     transaction (glue/txcanon); this stops the wallet from building it, whichever node it sends to.
//   - decode_tx: Transaction.Deserialize panics on an unknown transaction type (transaction/transaction.go,
//     consensus code, unchanged). The wallet decodes transaction bytes a daemon (any daemon the user points it at)
//     or a user hands it; decode_tx turns that panic into an error, so one undecodable transaction is skipped in the
//     history sync instead of aborting it, and the payment-proof check answers an error instead of panicking.
//
// Neither changes what a block or transaction may contain: walletapi is imported by no consensus package.

import (
	"fmt"
	"strings"

	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
)

// check_destination_keys refuses the first transfer whose destination decodes as an address with non-canonical key
// bytes (ErrNonCanonicalKey). A destination that is not an address (a name, resolved later) is left as it is.
func check_destination_keys(transfers []rpc.Transfer) error {
	for i, t := range transfers {
		d := strings.TrimSpace(t.Destination)
		if d == "" {
			continue
		}
		if _, err := rpc.NewAddress(d); err != nil {
			continue
		}
		if _, err := canonical_address_key(d); err != nil {
			return fmt.Errorf("transfer %d: destination refused: %w (an x >= P key decodes to the identity; CL-REG-IDENTITY / CL-DECODE-CANON)", i, err)
		}
	}
	return nil
}

// decode_tx is tx.Deserialize with a panic (an unknown transaction type) answered as an error.
func decode_tx(tx *transaction.Transaction, raw []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("transaction could not be decoded: %v", r)
		}
	}()
	return tx.Deserialize(raw)
}
