// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8

package txprecheck

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/deroproject/derohe/transaction"
)

// ring_byte_at is the offset of the first payload's ring-size byte in the synthetic body (header, height 1000, BLID,
// asset count 1, burn 0, SCID, RPC type, RPC payload), computed from the field widths, not from the peek under test.
func ring_byte_at() int {
	var b [binary.MaxVarintLen64]byte
	return 4 + binary.PutUvarint(b[:], 1000) + 32 + 1 + 1 + 32 + 1 + transaction.PAYLOAD_LIMIT
}

// r36 (B380, R35-B45): SendRawTransaction's raw gate refuses a first ring-size byte above 7 before Deserialize; every
// byte 0..7 is left to the decoder, and nothing the peek refuses is a transaction consensus would take.
func TestR36PeekRingRefusesOutOfRangeRingByte(t *testing.T) {
	raw := (&synth{}).bytes()
	at := ring_byte_at()
	if raw[at] != 1 {
		t.Fatalf("offset %d holds %d, want the synthetic ring byte 1 (ring 2)", at, raw[at])
	}
	if err := PeekWindow(raw, 1000); err != nil {
		t.Fatalf("well-formed body refused: %v", err)
	}
	for v := 0; v <= MAX_RING_BYTE; v++ {
		b := append([]byte(nil), raw...)
		b[at] = byte(v)
		if err := PeekWindow(b, 1000); err != nil {
			t.Fatalf("ring byte %d refused by the peek: %v (the decoder decides 0..7)", v, err)
		}
	}
	for _, v := range []int{8, 9, 31, 63, 64, 65, 128, 200, 255} {
		b := append([]byte(nil), raw...)
		b[at] = byte(v)
		err := PeekWindow(b, 1000)
		if !errors.Is(err, ErrStructure) {
			t.Fatalf("ring byte %d: peek %v, want ErrStructure", v, err)
		}
		if tx, derr := decode(b); derr == nil && Check(&tx) == nil {
			t.Fatalf("ring byte %d: the peek refused a body the decoder and the structural rules accept", v)
		}
	}
}

// the peek never refuses what it cannot reach: a cut body, an SC/registration header, or no payload count
func TestR36PeekRingShortBodiesPass(t *testing.T) {
	raw := (&synth{}).bytes()
	at := ring_byte_at()
	for _, cut := range []int{9, 40, 42, at - 1, at} {
		if err := PeekWindow(raw[:cut], 1000); err != nil && errors.Is(err, ErrStructure) {
			t.Fatalf("cut at %d: %v (left to Deserialize)", cut, err)
		}
	}
	reg := (&transaction.Transaction{Transaction_Prefix: transaction.Transaction_Prefix{Version: 1, TransactionType: transaction.REGISTRATION}}).Serialize()
	if err := PeekWindow(reg, 5); err != nil {
		t.Fatalf("registration: %v", err)
	}
}
