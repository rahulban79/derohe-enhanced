// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package walletapi

import (
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/bn256"
	"github.com/deroproject/derohe/rpc"
)

// r36 (B297): an address whose key bytes hold x >= P (it decodes to the identity) is refused as a transfer
// destination before any ring, balance or proof work; the canonical address of a real key passes the check.
func TestR36TransferRefusesNonCanonicalDestination(t *testing.T) {
	w := r22_wallet(t)
	var key []byte
	for k := int64(1); k < 64 && key == nil; k++ {
		enc := new(bn256.G1).ScalarBaseMult(big.NewInt(k)).EncodeCompressed()
		x := new(big.Int).Add(new(big.Int).SetBytes(enc[:32]), bn256.P)
		if x.BitLen() <= 256 {
			key = make([]byte, 33)
			x.FillBytes(key[:32])
		}
	}
	bad := r22_address(t, "deto", key)
	if _, err := rpc.NewAddress(bad); err != nil {
		t.Fatalf("premise changed: the x >= P address no longer decodes: %v", err)
	}
	_, err := w.TransferPayload0([]rpc.Transfer{{Destination: bad, Amount: 1}}, 2, false, rpc.Arguments{}, 0, true)
	if !errors.Is(err, ErrNonCanonicalKey) {
		t.Fatalf("a non-canonical destination must be refused with ErrNonCanonicalKey, got %v", err)
	}
	good := w.GetAddress().String()
	if err := check_destination_keys([]rpc.Transfer{{Destination: good}, {Destination: "a-name"}, {Destination: ""}}); err != nil {
		t.Fatalf("a canonical address, a name and an empty destination pass the key check: %v", err)
	}
}

// r36 (B309): an unknown transaction type answers an error through the wallet's decoders, not a panic
func TestR36WalletDecodeUnknownType(t *testing.T) {
	const genuine = "deroproof1qyzlkv8x5cp7tgh3eeqjuu6nenaf0vfjcpm3fl784tkaa6tqpz2jsqdzvfyyskpq0kjaju7h2lw6h48g7fjsmgamxex0szh65f59tk7k82g3f39yt46ky4j4rgqqrp4q0wqa3c"
	w := r22_wallet(t)
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("VerifyReceivedPaymentProof panicked on an unknown transaction type: %v", r)
			}
		}()
		_, err := w.VerifyReceivedPaymentProof(genuine, "01000063", [][]string{{}})
		if err == nil || !strings.Contains(err.Error(), "could not be decoded") {
			t.Fatalf("want the decode error, got %v", err)
		}
	}()
}
