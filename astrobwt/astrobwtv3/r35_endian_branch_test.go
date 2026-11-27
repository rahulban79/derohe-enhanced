package astrobwtv3

// R35 B383 (finding GL35-05): test-only KAT of the !LittleEndian serialization branch of AstroBWTv3, run on a
// little-endian host. The branch is consensus code and is not changed. The test pins (1) that the branch's source
// line is still the 2-byte-stride form in both copies, (2) that this stride does not reproduce the little-endian
// byte view the network hashes (the sa_bytes view of the LittleEndian branch) while a 4-byte stride would, and
// (3) that this host takes the LittleEndian branch. Today the big-endian build does not compile at all
// (endian_big.go uses unsafe without importing it), so the wrong branch cannot run; cmd/derod also refuses to start
// on a !LittleEndian build (endian_guard_r35.go).

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

const r35_be_line = "binary.LittleEndian.PutUint32(s[i<<1:], uint32(c))"

// the !LittleEndian branch, as written in pow.go / gpu_bridge.go, with the stride as a parameter
func r35_be_serialize(sa []int32, shift uint) []byte {
	s := make([]byte, len(sa)*4+4)
	for i, c := range sa {
		binary.LittleEndian.PutUint32(s[i<<shift:], uint32(c))
	}
	return s[:len(sa)*4]
}

// the bytes the LittleEndian branch hashes: the in-memory []int32 on a little-endian host
func r35_le_view(sa []int32) []byte {
	b := make([]byte, len(sa)*4)
	for i, c := range sa {
		binary.LittleEndian.PutUint32(b[i*4:], uint32(c))
	}
	return b
}

func TestR35AstroBWTv3BigEndianStride(t *testing.T) {
	for _, f := range []string{"pow.go", "gpu_bridge.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(b), r35_be_line); n != 1 {
			t.Fatalf("%s: the big-endian branch line occurs %d times, want 1 (the pinned 2-byte stride); if it was "+
				"fixed, update this KAT and the GL35-05 disclosure", f, n)
		}
	}
	if !LittleEndian {
		t.Fatal("this test expects a little-endian host")
	}
	sa := []int32{7, 0x01020304, 3, 0x7fffffff, 42, 1, 0, 9}
	le := r35_le_view(sa)
	if bytes.Equal(r35_be_serialize(sa, 1), le) {
		t.Fatal("the 2-byte stride reproduced the little-endian view")
	}
	if !bytes.Equal(r35_be_serialize(sa, 2), le) {
		t.Fatal("a 4-byte stride does not reproduce the little-endian view")
	}
	// the 2-byte stride leaves the upper half zero and keeps only the low 16 bits of all but the last entry
	got := r35_be_serialize(sa, 1)
	if !bytes.Equal(got[len(sa)*2+2:], make([]byte, len(sa)*2-2)) {
		t.Fatalf("upper half not zero: %x", got)
	}
	// one real hash on this host goes through the LittleEndian branch and is stable
	if a, b := AstroBWTv3([]byte("r35")), AstroBWTv3([]byte("r35")); a != b {
		t.Fatal("AstroBWTv3 is not deterministic")
	}
}
