package blockchain

// R36 B11: test-only PIN of the non-atomic block write in storefs.go. WriteBlock writes the final file name in place
// (ioutil.WriteFile: open O_TRUNC, write; no temp file, no rename, no fsync), so a crash mid-write leaves a
// complete-looking name over a partial body, and ReadBlock / ReadTX return that body without any check. The atomic
// tmp+rename fix for blocks is a guarded blockchain/ change and stays upstream (the R36 write-first order, B345, does
// not make a single write atomic). WriteTX is atomic since R36 B344 (guard class storage-write-tx-atomic, D-58/D-60):
// an identical rewrite is skipped, other bytes go tmp+fsync+rename (r36_writetx_atomic_test.go); this pin now records
// that, and that ReadTX still returns whatever bytes are under the name. The damage is found offline instead by the read-only store gate
// `tools/storecheck --full` on an APFS clone (decode + re-hash of every block and tx file against its name:
// tools/storecheck TestR23cStorecheckTornBlock, TestR35StorecheckFullSideAndTornBlockFile,
// TestR35StorecheckFullTornTxOutsideAnyBlock). Planted mutations gm-r36-b11-block-tmp-rename / -tx-tmp-rename.

import (
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

func TestR36StorefsWritesInPlacePinned(t *testing.T) {
	s := &storefs{basedir: t.TempDir()}
	var h [32]byte
	h[0], h[1], h[16], h[17] = 0xab, 0xcd, 0x12, 0x34
	diff := big.NewInt(7)

	// block: a second write of the same name reuses the inode (written in place, not renamed over)
	if err := s.WriteBlock(h, []byte("first body"), diff, 3, 9); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(s.getpath(h), block_filename(h, diff, 3, 9))
	before, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.WriteBlock(h, []byte("second"), diff, 3, 9); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("WriteBlock no longer writes in place (a new inode): B11 changed, update the pin and the row")
	}
	// a torn body under a valid name is returned as is
	if err = os.WriteFile(name, []byte("sec"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, e2 := s.ReadBlock(h); e2 != nil || string(b) != "sec" {
		t.Fatalf("ReadBlock of a torn file: %q, %v (want the torn bytes, no error: nothing checks them)", b, e2)
	}

	// tx: the same
	if err = s.WriteTX(h, []byte("tx body one")); err != nil {
		t.Fatal(err)
	}
	txname := filepath.Join(s.getpathtx(h), "abcd000000000000000000000000000012340000000000000000000000000000.tx")
	before, err = os.Stat(txname)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.WriteTX(h, []byte("tx two")); err != nil {
		t.Fatal(err)
	}
	after, err = os.Stat(txname)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Fatal("WriteTX rewrote the live tx file in place (same inode): the B344 atomic replace is gone")
	}
	if err := os.WriteFile(txname, []byte("tx"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := s.ReadTX(h); err != nil || string(b) != "tx" {
		t.Fatalf("ReadTX of a torn file: %q, %v", b, err)
	}
}
