package txcanon

// r34 W34-11 (CRIT-11): an SC tx whose SCDATA window carries bytes after its CBOR map decodes to the same arguments
// and txid (transaction/r34_sc_encoding_test.go TestR34SCDATATrailingBytes). The RPC gate must see it as a
// NON-canonical body that re-encodes to an equivalent tx: accepted and counted in tx_noncanonical_encoding_total; the
// node's own encoding of the decoded tx carries no pad (which bytes the pool relays is not tested here).

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
)

func TestR34SCDATAPadIsNonCanonicalButEquivalent(t *testing.T) {
	h, err := os.ReadFile("../emission/testdata/hf3_414f79b8.tx.hex")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(h)))
	if err != nil {
		t.Fatal(err)
	}
	var tx transaction.Transaction
	if err := tx.Deserialize(raw); err != nil {
		t.Fatal(err)
	}
	var scid crypto.Hash
	scid[0] = 0x34
	tx.TransactionType, tx.Value = transaction.SC_TX, 5000
	tx.SCDATA = rpc.Arguments{
		{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
		{Name: rpc.SCID, DataType: rpc.DataHash, Value: scid},
		{Name: "entrypoint", DataType: rpc.DataString, Value: "Deposit"},
	}
	body := tx.Serialize()
	data, _ := tx.SCDATA.MarshalBinary()
	hdr := tx.SerializeHeader()
	end := len(hdr)
	start := end - len(data)
	var vb [binary.MaxVarintLen64]byte
	vl := binary.PutUvarint(vb[:], uint64(len(data)))
	n := binary.PutUvarint(vb[:], uint64(len(data)+2))
	padded := append(append(append(append(append([]byte{}, body[:start-vl]...), vb[:n]...), data...), 0x00, 0xff), body[end:]...)

	var back transaction.Transaction
	if err := back.Deserialize(padded); err != nil {
		t.Fatal(err)
	}
	before := nonCanonical.Get()
	canonical, err := Check(padded, &back)
	if err != nil || canonical {
		t.Fatalf("padded SC body: canonical %v err %v; want non-canonical, accepted", canonical, err)
	}
	if nonCanonical.Get() != before+1 {
		t.Fatal("tx_noncanonical_encoding_total did not count the padded body")
	}
	if !bytes.Equal(back.Serialize(), body) {
		t.Fatal("the node's own encoding keeps the pad")
	}
	if canonical, err := Check(body, &tx); err != nil || !canonical {
		t.Fatalf("unpadded SC body: canonical %v err %v", canonical, err)
	}
}
