package main

// R35 B348 (finding DVM35-04): graviton declares MAX_KEYSIZE 448 but never enforces it, and its leaf loader reads a
// leaf through a [4*MINBLOCK]byte (2,048-byte) buffer with no re-read for the key. This test-only pin commits keys
// of growing size to an on-disk store in a temp dir, reopens the store from disk and reads every key back. vendor/
// is unchanged.
//
// MEASURED (R35, this test): keys up to 2,045 bytes commit, reload and read back; a 2,046-byte key makes
// graviton.Commit return "invalid value size", and a 4,096-byte key makes Commit panic ("slice bounds out of range
// [:4098] with capacity 2048"). Both fail INSIDE Commit, where the leaf just written is read back through the 2,048-byte
// buffer (node_leaf.go loadfullleaffromstore), not on a later reload as the finding assumed. The chain commits a
// block's trees with `if err != nil { panic(err) }` (blockchain.go Add_Complete_Block) inside a deferred recover, so a
// block whose SC execution STOREs such a key is refused by every node that executes it (ErrPanic), consistently:
// a template-poison / lost-block class for the miner whose template carries the tx, not a split (disclosure only,
// D-21). The mainnet census (dvmcensus) measures the longest stored key.
import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/deroproject/graviton"
)

func r35KeyRoundTrip(t *testing.T, n int) (outcome string) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{'k'}, n)
	val := []byte("v")
	func() {
		defer func() {
			if r := recover(); r != nil {
				outcome = fmt.Sprintf("panic on write: %v", r)
			}
		}()
		s, err := graviton.NewDiskStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		ss, _ := s.LoadSnapshot(0)
		tree, _ := ss.GetTree("t")
		for i := 0; i < 3; i++ { // neighbours, so the tree has inner nodes as well as the big leaf
			tree.Put([]byte{byte('a' + i)}, val)
		}
		if err := tree.Put(key, val); err != nil {
			outcome = "put refused: " + err.Error()
			return
		}
		if _, err := graviton.Commit(tree); err != nil {
			outcome = "commit refused: " + err.Error()
			return
		}
		s.Close()
	}()
	if outcome != "" {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			outcome = fmt.Sprintf("panic on reload: %v", r)
		}
	}()
	s, err := graviton.NewDiskStore(dir)
	if err != nil {
		return "reopen error: " + err.Error()
	}
	defer s.Close()
	ss, err := s.LoadSnapshot(0)
	if err != nil {
		return "snapshot error: " + err.Error()
	}
	tree, err := ss.GetTree("t")
	if err != nil {
		return "tree error: " + err.Error()
	}
	got, err := tree.Get(key)
	if err != nil {
		return "get error: " + err.Error()
	}
	if !bytes.Equal(got, val) {
		return "wrong value"
	}
	return "ok"
}

func TestR35GravitonLongKeyReload(t *testing.T) {
	for _, c := range []struct {
		n    int
		want string // outcome prefix
	}{{448, "ok"}, {1191, "ok"}, {2000, "ok"}, {2045, "ok"}, {2046, "commit refused: invalid value size"}, {4096, "panic on write: runtime error: slice bounds out of range"}} {
		o := r35KeyRoundTrip(t, c.n)
		t.Logf("key %5d bytes: %s", c.n, o)
		if !strings.HasPrefix(o, c.want) {
			t.Errorf("key %d bytes: %s, want %s", c.n, o, c.want)
		}
	}
	if keyLeafBuffer != 2045 {
		t.Errorf("the census bound keyLeafBuffer is %d, the measured last good key length is 2045", keyLeafBuffer)
	}
}
