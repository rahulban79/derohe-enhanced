package main

// R35 B348: the census end to end on a synthetic on-disk store (temp dir): topo.map's last record selects the state
// version; every SC meta key is classified from its code key (DVM-S1, REM truncation, HEX chain, SCID byte rule) and
// every data-tree key is measured; the record carries SCIDs and flags, never source text; the store guard and the
// pruned-height floor refuse.

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/graviton"
)

const (
	r35cS1   = "Function Initialize() Uint64\n10 GOTO 20\n20 // done\n30 RETURN 0\nEnd Function\n"
	r35cHex  = "Function Initialize() Uint64\n10 DIM s as String\n20 LET s = HEX(s)\n30 GOTO 20\nEnd Function\n"
	r35cOK   = "Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n"
	r35cSafe = "SECRET-SOURCE-MARKER"
)

func r35Store(t *testing.T, topo int64) string {
	dir := t.TempDir()
	s, err := graviton.NewDiskStore(filepath.Join(dir, "balances"))
	if err != nil {
		t.Fatal(err)
	}
	ss, _ := s.LoadSnapshot(0)
	meta, _ := ss.GetTree(config.SC_META)
	trees := []*graviton.Tree{meta}
	for i, code := range []string{r35cS1, r35cHex, r35cOK + "// " + r35cSafe} {
		var id crypto.Hash
		id[0], id[1], id[31] = 0x90, byte(i), 0x90
		if i == 2 {
			id[0] = 0x10 // breaks the install byte rule
		}
		tree, _ := ss.GetTree(string(id[:]))
		tree.Put(dvm.SC_Code_Key(id), dvm.Variable{Type: dvm.String, ValueString: code}.MarshalBinaryPanic())
		if i == 1 {
			tree.Put([]byte(strings.Repeat("k", 500)), []byte("v"))
		}
		meta.Put(id[:], []byte{0})
		trees = append(trees, tree)
	}
	version, err := graviton.Commit(trees...)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	rec := make([]byte, 2*topoRecordSize) // a filled record, then a clean one (Count skips clean records)
	rec[0] = 1
	binary.LittleEndian.PutUint64(rec[32:], version)
	binary.LittleEndian.PutUint64(rec[40:], uint64(topo))
	f := make([]byte, int(topo)*int(topoRecordSize))
	f = append(f, rec...)
	if err := os.WriteFile(filepath.Join(dir, "topo.map"), f, 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestR35DvmCensus(t *testing.T) {
	saved := checkCopy
	defer func() { checkCopy = saved }()
	checkCopy = func(p, env string) (string, error) { return p, nil }

	// the floor refuses a tip below the pruned height; the census then runs with the floor lowered to the fake tip
	dir := r35Store(t, 5)
	if c := run(dir); !strings.Contains(c.Error, "below") {
		t.Fatalf("a clone below the pruned height must be refused: %+v", c.Error)
	}
	minTopoSaved := minTopoVar
	minTopoVar = 0
	defer func() { minTopoVar = minTopoSaved }()
	c := run(dir)
	if c.Error != "" {
		t.Fatal(c.Error)
	}
	if c.Topoheight != 5 || c.SCMetaKeys != 3 || c.WithCode != 3 || c.Parsed != 3 {
		t.Fatalf("census shape: %+v", c)
	}
	if c.S1Contracts != 1 || c.S1Jumps != 1 || c.TruncContracts != 1 || c.HexChainContracts != 1 || c.ByteRule != 1 ||
		c.KeysOver448 != 1 || c.KeysOver2045 != 0 || c.ContractsOver448 != 1 || c.KeyMax != 500 {
		t.Fatalf("census classes: %+v", c)
	}
	flags := map[string]string{}
	for _, f := range c.Flagged {
		flags[f.SCID[:4]] = strings.Join(f.Flags, ",")
	}
	if flags["9000"] != "dvms1,empty_by_truncation" || flags["9001"] != "hexchain,key_over_448" || flags["1002"] != "scid_byte_rule" {
		t.Fatalf("flags: %v", flags)
	}
	b, _ := json.Marshal(c)
	if strings.Contains(string(b), r35cSafe) || strings.Contains(string(b), "GOTO") {
		t.Fatal("the record carries contract source text")
	}
	if c2 := run(dir); c2.Digest != c.Digest || c2.Digest == "" {
		t.Fatal("the census digest is not a function of the store")
	}
	// the guard's refusal is the census's error
	for _, refuse := range []string{"FORENSICS_STORE_COPY_OK", ""} { // the balances copy, then the datadir itself
		refuse := refuse
		checkCopy = func(p, env string) (string, error) {
			if env == refuse {
				return "", errors.New("refused: live store")
			}
			return p, nil
		}
		if c := run(dir); !strings.Contains(c.Error, "refused") {
			t.Fatalf("guard refusal (%q) not honoured: %q", refuse, c.Error)
		}
	}
}
