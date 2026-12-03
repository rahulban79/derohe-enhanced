package blockchain

// R36 B344 (guard class storage-write-tx-atomic, user decision D-58 "Approve, guarded", coordinator D-60): WriteTX
// truncated and rewrote an existing tx file in place, so a crash mid-write left a torn body under a valid name and
// (from HF3 on) every later block re-including the txid failed 'TX data mismatch' for good (pinned by
// TestR35TornTxReincludeRejected). WriteTX now skips a write whose bytes are already there and otherwise writes a temp
// file in the same directory, fsyncs it and renames it over the target. All tests run on storefs trees in
// t.TempDir(), never a real datadir.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func r36_txh() (h [32]byte) {
	h[0], h[1], h[16], h[17] = 0x9a, 0xbc, 0x21, 0x43
	return
}

func r36_txfile(s *storefs, h [32]byte) string {
	return filepath.Join(s.getpathtx(h), fmt.Sprintf("%x.tx", h[:]))
}

// the names in the tx's directory (a stray temp file shows up here)
func r36_dir_names(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// An identical rewrite leaves the file untouched: same inode, same mtime (the pre-r36 write truncated and rewrote it).
func TestR36WriteTXIdenticalUntouched(t *testing.T) {
	s := &storefs{basedir: t.TempDir()}
	h := r36_txh()
	data := []byte("the stored tx bytes")
	if err := s.WriteTX(h, data); err != nil {
		t.Fatal(err)
	}
	name := r36_txfile(s, h)
	past := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(name, past, past); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.WriteTX(h, append([]byte(nil), data...)); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("identical rewrite replaced the file (new inode)")
	}
	if !after.ModTime().Equal(past) {
		t.Fatalf("identical rewrite touched the file: mtime %v, want %v", after.ModTime(), past)
	}
	if b, err := s.ReadTX(h); err != nil || string(b) != string(data) {
		t.Fatalf("ReadTX = %q, %v", b, err)
	}
	if got := r36_dir_names(t, s.getpathtx(h)); len(got) != 1 {
		t.Fatalf("directory holds %v, want only the tx file", got)
	}
}

// Different bytes replace the file by rename (a new inode, never the live file truncated); a torn copy is healed; no
// temp file is left behind.
func TestR36WriteTXReplacesAtomically(t *testing.T) {
	s := &storefs{basedir: t.TempDir()}
	h := r36_txh()
	full := []byte("a complete tx body of some length")
	if err := s.WriteTX(h, full); err != nil {
		t.Fatal(err)
	}
	name := r36_txfile(s, h)
	// a torn copy under the valid name (what a crash mid-write of the old in-place write leaves)
	if err := os.WriteFile(name, full[:7], 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.WriteTX(h, full); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Fatal("a different-bytes write reused the inode: the live file was rewritten in place, not renamed over")
	}
	if after.Mode().Perm() != 0600 {
		t.Fatalf("mode %v, want 0600 (as ioutil.WriteFile gave)", after.Mode().Perm())
	}
	if b, err := s.ReadTX(h); err != nil || string(b) != string(full) {
		t.Fatalf("ReadTX after heal = %q, %v", b, err)
	}
	if got := r36_dir_names(t, s.getpathtx(h)); len(got) != 1 || got[0] != filepath.Base(name) {
		t.Fatalf("directory holds %v, want only %s", got, filepath.Base(name))
	}
}

// A failure before the rename leaves the old file intact (same inode, same bytes), returns the error, and leaves no
// temp file; the temp lives in the tx's own directory and its name never ends in ".tx", so neither ReadTX,
// migrate_old_tx nor the tools/storecheck census (strings.HasSuffix(name, ".tx")) counts it as a tx.
func TestR36WriteTXFailedRenameKeepsOld(t *testing.T) {
	s := &storefs{basedir: t.TempDir()}
	h := r36_txh()
	oldb := []byte("old intact tx")
	if err := s.WriteTX(h, oldb); err != nil {
		t.Fatal(err)
	}
	name := r36_txfile(s, h)
	before, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}

	saved := r36_tx_rename
	defer func() { r36_tx_rename = saved }()
	var tmpname string
	var tmpbytes []byte
	boom := errors.New("simulated crash before rename")
	r36_tx_rename = func(from, to string) error {
		tmpname = from
		tmpbytes, _ = os.ReadFile(from)
		return boom
	}
	if err = s.WriteTX(h, []byte("new bytes that never land")); !errors.Is(err, boom) {
		t.Fatalf("WriteTX error = %v, want the rename failure", err)
	}
	r36_tx_rename = saved

	if tmpname == "" {
		t.Fatal("premise: the different-bytes write reached the rename")
	}
	if filepath.Dir(tmpname) != filepath.Dir(name) {
		t.Fatalf("temp %s is not in the tx's directory %s (rename would not be atomic)", tmpname, filepath.Dir(name))
	}
	if strings.HasSuffix(tmpname, ".tx") {
		t.Fatalf("temp name %s ends in .tx: a store census would count it as a tx file", filepath.Base(tmpname))
	}
	if string(tmpbytes) != "new bytes that never land" {
		t.Fatalf("temp held %q before the rename, want the complete new bytes", tmpbytes)
	}
	after, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("the failed write replaced the live file")
	}
	if b, err := s.ReadTX(h); err != nil || string(b) != string(oldb) {
		t.Fatalf("ReadTX after the failed write = %q, %v (want the old bytes)", b, err)
	}
	names := r36_dir_names(t, s.getpathtx(h))
	if len(names) != 1 || names[0] != filepath.Base(name) {
		t.Fatalf("directory holds %v after the failed write, want only %s (stray temp)", names, filepath.Base(name))
	}
	txfiles := 0
	for _, n := range names {
		if strings.HasSuffix(n, ".tx") {
			txfiles++
		}
	}
	if txfiles != 1 {
		t.Fatalf("census counts %d tx files, want 1", txfiles)
	}
}

// Differential: one sequence of WriteTX / DeleteTX calls on fresh trees with the pre-r36 in-place write
// (r36_legacy_storage) and with the r36 write: every returned error, every ReadTX result and every file of the tree
// (name and bytes) are identical after every step.
func TestR36WriteTXDifferentialSameFiles(t *testing.T) {
	old := r36_legacy_storage
	defer func() { r36_legacy_storage = old }()
	a, b := r36_txh(), r36_txh()
	b[0], b[16] = 0x01, 0x21 // same new-layout directory as a, other legacy directory
	type op struct {
		del  bool
		h    [32]byte
		data string
	}
	seq := []op{
		{false, a, "first"}, {false, a, "first"}, {false, a, "second, longer body"}, {false, a, "2nd"},
		{false, b, "other"}, {false, a, ""}, {false, a, "after empty"}, {true, a, ""}, {false, a, "again"},
		{false, b, "other"}, {true, b, ""}, {false, b, "b back"},
	}
	run := func(legacy bool) []string {
		r36_legacy_storage = legacy
		s := &storefs{basedir: t.TempDir()}
		var out []string
		for i, o := range seq {
			var err error
			if o.del {
				err = s.DeleteTX(o.h)
			} else {
				err = s.WriteTX(o.h, []byte(o.data))
			}
			ra, ea := s.ReadTX(a)
			rb, eb := s.ReadTX(b)
			out = append(out, fmt.Sprintf("%d err=%v a=%q/%v b=%q/%v tree=%v", i, err != nil, ra, ea != nil, rb, eb != nil,
				r36_tree(t, filepath.Join(s.basedir, "bltx_store"))))
		}
		return out
	}
	legacy, now := run(true), run(false)
	for i := range legacy {
		if legacy[i] != now[i] {
			t.Fatalf("step %d differs:\n pre-r36: %s\n r36:     %s", i, legacy[i], now[i])
		}
	}
}
