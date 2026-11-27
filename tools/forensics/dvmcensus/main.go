// Command dvmcensus is the R35 census of the DVM resource-bound class over every installed contract (rft B348,
// R35-B13, R35-P7; finding DVM35-03/DVM35-04). Read-only, on an APFS CLONE of a node's datadir only.
//
//	FORENSICS_STORE_COPY_OK=<abs clone>/mainnet/balances dvmcensus -datadir <abs clone>/mainnet [-out census.json]
//
// It reads the clone's last topo record (topo.map: topoheight, state version, height), opens the balances store at
// that state version and, for every key of the SC meta tree (one per installed contract), reads the contract's code
// key and classifies the code with glue/dvmscreen (the DVM's own parser): DVM-S1 jumps to an empty line, parsed
// empty lines and those made empty by a comment or a REM-prefixed first token, HEX chains. It walks every key of the
// contract's data tree for the key-size classes against graviton's leaf buffer (vendor graviton const.go MINBLOCK
// 512: MAX_KEYSIZE 448 is declared but never enforced; node_leaf.go loads a leaf through a [4*MINBLOCK]byte buffer,
// so a key past 2,048 - 3 bytes cannot be read back). It also counts SCIDs that break the install byte rule
// (blockchain.go Add_TX_To_Pool: txid[0] and txid[31] >= 0x80).
//
// The record holds counts, the SCIDs of flagged contracts and their class flags, and a digest over (scid, sha256 of
// code) of every contract; never contract source text. graviton opens a store O_RDWR, so the balances directory must
// be named by FORENSICS_STORE_COPY_OK and must not be a live store (tools/internal/storeguard).
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/glue/dvmscreen"
	"github.com/deroproject/derohe/tools/internal/storeguard"
	"github.com/deroproject/graviton"
)

const (
	topoRecordSize = 48        // blockchain/storetopo.go TOPORECORD_SIZE
	keyDeclared    = 448       // graviton MAX_KEYSIZE (declared, unenforced)
	keyLeafBuffer  = 4*512 - 3 // graviton node_leaf.go [4*MINBLOCK]byte less the leaf's type and length bytes
)

// minTopoVar is the lowest clone tip the census reads: never state below the pruned height (rft rule); tests lower it.
var minTopoVar = int64(7498540)

// checkCopy is the store guard (tests replace it: the real one reads the process list).
var checkCopy = storeguard.CheckCopy

type flagged struct {
	SCID  string   `json:"scid"`
	Flags []string `json:"flags"`
}

type census struct {
	Kind              string           `json:"kind"`
	Tool              string           `json:"tool"`
	MeasuredAt        string           `json:"measured_at"`
	Topoheight        int64            `json:"topoheight"`
	Height            int64            `json:"height"`
	StateVersion      uint64           `json:"state_version"`
	SCMetaKeys        int64            `json:"sc_meta_keys"`
	WithCode          int64            `json:"contracts_with_code"`
	NoCode            int64            `json:"contracts_without_code"`
	ParseFail         int64            `json:"contracts_parse_fail"`
	Parsed            int64            `json:"contracts_parsed"`
	S1Contracts       int64            `json:"s1_contracts"`
	S1Jumps           int64            `json:"s1_jumps"`
	EmptyContracts    int64            `json:"empty_line_contracts"`
	EmptyLines        int64            `json:"empty_lines"`
	TruncContracts    int64            `json:"empty_by_truncation_contracts"`
	TruncLines        int64            `json:"empty_by_truncation_lines"`
	HexCallContracts  int64            `json:"hex_call_contracts"`
	HexCalls          int64            `json:"hex_calls"`
	HexChainContracts int64            `json:"hexchain_contracts"`
	HexChainSites     int64            `json:"hexchain_sites"`
	Keys              int64            `json:"sc_tree_keys"`
	KeyMax            int              `json:"sc_key_len_max"`
	KeysOver448       int64            `json:"sc_keys_over_448"`
	KeysOver2045      int64            `json:"sc_keys_over_2045"`
	ContractsOver448  int64            `json:"contracts_with_key_over_448"`
	KeyBuckets        map[string]int64 `json:"sc_key_len_buckets"`
	ValueMax          int              `json:"sc_value_len_max"`
	CodeLenMax        int              `json:"code_len_max"`
	ByteRule          int64            `json:"scid_byte_rule_violations"`
	Flagged           []flagged        `json:"flagged"`
	Digest            string           `json:"census_digest"`
	WallSeconds       float64          `json:"wall_seconds"`
	Error             string           `json:"error,omitempty"`
}

func bucket(n int) string {
	switch {
	case n <= 32:
		return "0-32"
	case n <= 64:
		return "33-64"
	case n <= 128:
		return "65-128"
	case n <= keyDeclared:
		return "129-448"
	case n <= keyLeafBuffer:
		return "449-2045"
	}
	return "2046+"
}

// lastTopo reads the last non-clean record of topo.map (blockchain/storetopo.go Count/Read).
func lastTopo(datadir string) (topo int64, version uint64, height int64, err error) {
	b, err := os.ReadFile(filepath.Join(datadir, "topo.map"))
	if err != nil {
		return
	}
	var zero [32]byte
	for i := int64(len(b))/topoRecordSize - 1; i >= 0; i-- {
		r := b[i*topoRecordSize : (i+1)*topoRecordSize]
		version = binary.LittleEndian.Uint64(r[32:40])
		height = int64(binary.LittleEndian.Uint64(r[40:48]))
		var id [32]byte
		copy(id[:], r[:32])
		if id != zero || version != 0 || height != 0 {
			return i, version, height, nil
		}
	}
	return 0, 0, 0, fmt.Errorf("topo.map holds no record")
}

// classify adds one contract to c and returns its flags.
func classify(c *census, scid []byte, code string, haveCode bool) (flags []string) {
	if len(scid) == 32 && (scid[0] < 0x80 || scid[31] < 0x80) {
		c.ByteRule++
		flags = append(flags, "scid_byte_rule")
	}
	if !haveCode {
		c.NoCode++
		return
	}
	c.WithCode++
	if len(code) > c.CodeLenMax {
		c.CodeLenMax = len(code)
	}
	r := dvmscreen.Analyze(code)
	if !r.ParseOK {
		c.ParseFail++
		return append(flags, "parse_fail")
	}
	c.Parsed++
	if len(r.S1) > 0 {
		c.S1Contracts++
		c.S1Jumps += int64(len(r.S1))
		flags = append(flags, "dvms1")
	}
	if r.EmptyLines > 0 {
		c.EmptyContracts++
		c.EmptyLines += int64(r.EmptyLines)
	}
	if r.EmptyByTruncation > 0 {
		c.TruncContracts++
		c.TruncLines += int64(r.EmptyByTruncation)
		flags = append(flags, "empty_by_truncation")
	}
	if r.HexCalls > 0 {
		c.HexCallContracts++
		c.HexCalls += int64(r.HexCalls)
	}
	if len(r.HexChains) > 0 {
		c.HexChainContracts++
		c.HexChainSites += int64(len(r.HexChains))
		flags = append(flags, "hexchain")
	}
	return
}

func run(datadir string) (c census) {
	t0 := time.Now()
	c = census{Kind: "dvm_census", Tool: "tools/forensics/dvmcensus", MeasuredAt: t0.UTC().Format(time.RFC3339), KeyBuckets: map[string]int64{}, Flagged: []flagged{}}
	defer func() {
		if r := recover(); r != nil {
			c.Error = fmt.Sprintf("recovered panic: %v", r)
		}
		c.WallSeconds = time.Since(t0).Seconds()
	}()
	abs, err := filepath.Abs(datadir)
	if err != nil {
		c.Error = err.Error()
		return
	}
	balances := filepath.Join(abs, "balances")
	if _, err = checkCopy(balances, "FORENSICS_STORE_COPY_OK"); err != nil {
		c.Error = err.Error()
		return
	}
	if _, err = checkCopy(abs, ""); err != nil { // the datadir itself must not be a live store either
		c.Error = err.Error()
		return
	}
	if c.Topoheight, c.StateVersion, c.Height, err = lastTopo(abs); err != nil {
		c.Error = err.Error()
		return
	}
	if c.Topoheight < minTopoVar {
		c.Error = fmt.Sprintf("clone tip %d is below %d", c.Topoheight, minTopoVar)
		return
	}
	store, err := graviton.NewDiskStore(balances)
	if err != nil {
		c.Error = err.Error()
		return
	}
	ss, err := store.LoadSnapshot(c.StateVersion)
	if err != nil {
		c.Error = err.Error()
		return
	}
	meta, err := ss.GetTree(config.SC_META)
	if err != nil {
		c.Error = err.Error()
		return
	}
	var ids [][]byte
	mc := meta.Cursor()
	for k, _, e := mc.First(); e == nil; k, _, e = mc.Next() {
		ids = append(ids, append([]byte(nil), k...))
	}
	sort.Slice(ids, func(i, j int) bool { return string(ids[i]) < string(ids[j]) })
	c.SCMetaKeys = int64(len(ids))
	digest := sha256.New()
	for _, id := range ids {
		tree, err := ss.GetTree(string(id))
		if err != nil {
			c.Error = err.Error()
			return
		}
		var scid crypto.Hash
		copy(scid[:], id)
		code, haveCode := "", false
		if b, err := tree.Get(dvm.SC_Code_Key(scid)); err == nil {
			var v dvm.Variable
			if v.UnmarshalBinary(b) == nil && v.Type == dvm.String {
				code, haveCode = v.ValueString, true
			}
		}
		flags := classify(&c, id, code, haveCode)
		over, overLeaf := false, false
		tc := tree.Cursor()
		for k, v, e := tc.First(); e == nil; k, v, e = tc.Next() {
			c.Keys++
			c.KeyBuckets[bucket(len(k))]++
			if len(k) > c.KeyMax {
				c.KeyMax = len(k)
			}
			if len(v) > c.ValueMax {
				c.ValueMax = len(v)
			}
			if len(k) > keyDeclared {
				c.KeysOver448++
				over = true
			}
			if len(k) > keyLeafBuffer {
				c.KeysOver2045++
				overLeaf = true
			}
		}
		if over {
			c.ContractsOver448++
			flags = append(flags, "key_over_448")
		}
		if overLeaf {
			flags = append(flags, "key_over_2045")
		}
		cs := sha256.Sum256([]byte(code))
		digest.Write(id)
		digest.Write(cs[:])
		if len(flags) > 0 {
			c.Flagged = append(c.Flagged, flagged{SCID: hex.EncodeToString(id), Flags: flags})
		}
	}
	c.Digest = hex.EncodeToString(digest.Sum(nil))
	return
}

func main() {
	datadir := flag.String("datadir", "", "the CLONED datadir (the directory holding balances/ and topo.map)")
	out := flag.String("out", "", "write the record here (default stdout)")
	flag.Parse()
	if *datadir == "" {
		fmt.Fprintln(os.Stderr, "usage: FORENSICS_STORE_COPY_OK=<abs clone>/balances dvmcensus -datadir <abs clone> [-out file]")
		os.Exit(2)
	}
	c := run(*datadir)
	b, _ := json.MarshalIndent(c, "", " ")
	if *out != "" {
		if err := os.WriteFile(*out, append(b, '\n'), 0600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	} else {
		os.Stdout.Write(append(b, '\n'))
	}
	if c.Error != "" {
		fmt.Fprintln(os.Stderr, "dvmcensus:", c.Error)
		os.Exit(1)
	}
}
