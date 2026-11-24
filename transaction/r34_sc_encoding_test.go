package transaction

// r34 W34-11 (CRIT-11): pins of the SC transaction encoding the game contracts and tools rely on. Tests only:
// transaction/ is consensus-guarded, nothing here changes a decoder.
//
//   TestR34SCTxRoundTrip            an SC_TX (gas in Value, SCDATA CBOR map) re-encodes byte for byte; txid unchanged
//   TestR34SCDATALengthBound        the SCDATA length prefix may not cross the body: "SC len out of possible range"
//   TestR34SCDATATrailingBytes      bytes after the first CBOR item inside the SCDATA window are accepted and DROPPED
//                                   by re-encoding (the txid is computed from the re-encoding): a body is canonical
//                                   only when Serialize(Deserialize(b)) == b (glue/txcanon accepts such a body and counts it, r34_scdata_pad_test.go)
//   TestR34SCDATADuplicateArgs      a repeated (name, type) argument is encoded once, the LAST value wins
//   TestR34SCDATANoSizeBoundHere    the decoder has no SCDATA size limit of its own: a body over
//                                   config.STARGATE_HE_MAX_TX_SIZE decodes; the limit is blockchain's tx size check

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

func r34SCArgs() rpc.Arguments {
	var scid crypto.Hash
	for i := range scid {
		scid[i] = byte(i + 1)
	}
	return rpc.Arguments{
		{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
		{Name: rpc.SCID, DataType: rpc.DataHash, Value: scid},
		{Name: "entrypoint", DataType: rpc.DataString, Value: "Deposit"},
		{Name: "epoch", DataType: rpc.DataUint64, Value: uint64(19793)},
		{Name: "note", DataType: rpc.DataString, Value: "r34"},
		{Name: "delta", DataType: rpc.DataInt64, Value: int64(-7)},
	}
}

// an SC tx built on the real HF3 body's payloads (the fixture of r31_proofs_fuzz_test.go)
func r34SCTx(t *testing.T, args rpc.Arguments) (Transaction, []byte) {
	tx, _ := r31Proofs(t)
	tx.TransactionType = SC_TX
	tx.Value = 5000 // gas
	tx.SCDATA = args
	return tx, tx.Serialize()
}

func r34SCWindow(t *testing.T, tx Transaction) (start, end int) {
	data, err := tx.SCDATA.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	h := tx.SerializeHeader()
	end = len(h)
	start = end - len(data)
	if !bytes.Equal(h[start:end], data) {
		t.Fatal("SCDATA is not the end of the header")
	}
	return
}

func scBytes(t *testing.T, a rpc.Arguments) []byte {
	b, err := a.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestR34SCTxRoundTrip(t *testing.T) {
	tx, body := r34SCTx(t, r34SCArgs())
	var back Transaction
	if err := back.Deserialize(body); err != nil {
		t.Fatalf("SC tx does not decode: %v", err)
	}
	if back.TransactionType != SC_TX || back.Value != 5000 || len(back.SCDATA) != len(r34SCArgs()) {
		t.Fatalf("decoded type %d gas %d args %d", back.TransactionType, back.Value, len(back.SCDATA))
	}
	if !bytes.Equal(scBytes(t, back.SCDATA), scBytes(t, tx.SCDATA)) {
		t.Fatal("SCDATA changed in the round trip")
	}
	for _, a := range r34SCArgs() {
		if !back.SCDATA.Has(a.Name, a.DataType) || back.SCDATA.Value(a.Name, a.DataType) != a.Value {
			t.Fatalf("argument %s lost or changed: %v", a.Name, back.SCDATA.Value(a.Name, a.DataType))
		}
	}
	if !bytes.Equal(back.Serialize(), body) {
		t.Fatal("SC tx does not re-encode byte for byte")
	}
	if back.GetHash() != tx.GetHash() {
		t.Fatal("txid changed in the round trip")
	}
	// the order of the arguments does not matter: CBOR core-deterministic map order
	rev := r34SCArgs()
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	if tx2, body2 := r34SCTx(t, rev); !bytes.Equal(body2, body) || tx2.GetHash() != tx.GetHash() {
		t.Fatal("argument order changes the encoding")
	}
}

func TestR34SCDATALengthBound(t *testing.T) {
	tx, body := r34SCTx(t, r34SCArgs())
	start, _ := r34SCWindow(t, tx)
	data := scBytes(t, tx.SCDATA)
	var vb [binary.MaxVarintLen64]byte
	vl := binary.PutUvarint(vb[:], uint64(len(data)))
	prefix, rest := body[:start-vl], body[start:]
	for _, claim := range []uint64{uint64(len(rest)) + 1, 1 << 62} {
		n := binary.PutUvarint(vb[:], claim)
		bad := append(append(append([]byte{}, prefix...), vb[:n]...), rest...)
		var back Transaction
		err := back.Deserialize(bad)
		if err == nil || !strings.Contains(err.Error(), "SC len out of possible range") {
			t.Fatalf("claim %d: err %v, want SC len out of possible range", claim, err)
		}
	}
}

func TestR34SCDATATrailingBytes(t *testing.T) {
	tx, body := r34SCTx(t, r34SCArgs())
	start, end := r34SCWindow(t, tx)
	data := scBytes(t, tx.SCDATA)
	var vb [binary.MaxVarintLen64]byte
	vl := binary.PutUvarint(vb[:], uint64(len(data)))
	pad := []byte{0xde, 0xad, 0xbe}
	n := binary.PutUvarint(vb[:], uint64(len(data)+len(pad)))
	padded := append(append(append(append(append([]byte{}, body[:start-vl]...), vb[:n]...), data...), pad...), body[end:]...)
	var back Transaction
	if err := back.Deserialize(padded); err != nil {
		t.Fatalf("premise changed: padded SCDATA is refused (%v); update glue/txcanon's census", err)
	}
	if !bytes.Equal(scBytes(t, back.SCDATA), data) {
		t.Fatal("padded SCDATA decoded to different arguments")
	}
	if bytes.Equal(back.Serialize(), padded) || !bytes.Equal(back.Serialize(), body) {
		t.Fatal("re-encoding kept the pad")
	}
	if back.GetHash() != tx.GetHash() {
		t.Fatal("the pad moved the txid")
	}
}

func TestR34SCDATADuplicateArgs(t *testing.T) {
	a := append(r34SCArgs(), rpc.Argument{Name: "epoch", DataType: rpc.DataUint64, Value: uint64(1)})
	var back rpc.Arguments
	if err := back.UnmarshalBinary(scBytes(t, a)); err != nil {
		t.Fatal(err)
	}
	if len(back) != len(r34SCArgs()) || back.Value("epoch", rpc.DataUint64) != uint64(1) {
		t.Fatalf("duplicate: %d args, epoch %v; want %d args, epoch 1 (last wins)", len(back), back.Value("epoch", rpc.DataUint64), len(r34SCArgs()))
	}
	// the same name with another type is a different argument
	b := append(r34SCArgs(), rpc.Argument{Name: "epoch", DataType: rpc.DataString, Value: "x"})
	if err := back.UnmarshalBinary(scBytes(t, b)); err != nil || len(back) != len(b) {
		t.Fatalf("typed duplicate: %d args err %v", len(back), err)
	}
}

func TestR34SCDATANoSizeBoundHere(t *testing.T) {
	big := rpc.Arguments{
		{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_INSTALL)},
		{Name: rpc.SCCODE, DataType: rpc.DataString, Value: strings.Repeat("A", config.STARGATE_HE_MAX_TX_SIZE)},
	}
	_, body := r34SCTx(t, big)
	if len(body) <= config.STARGATE_HE_MAX_TX_SIZE {
		t.Fatalf("body %d bytes, want above %d", len(body), config.STARGATE_HE_MAX_TX_SIZE)
	}
	var back Transaction
	if err := back.Deserialize(body); err != nil {
		t.Fatalf("premise changed: the decoder now bounds SCDATA (%v)", err)
	}
	if len(back.SCDATA.Value(rpc.SCCODE, rpc.DataString).(string)) != config.STARGATE_HE_MAX_TX_SIZE {
		t.Fatal("SC code truncated")
	}
}
