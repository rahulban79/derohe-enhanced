// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

// Command storecheck is a READ-ONLY integrity scan of a derod block/tx store (r23c chainperf).
//
// Why: blockchain/storefs.go writes every block and tx with ioutil.WriteFile straight into its final name (no temp
// file, no fsync, no rename), and the block's difficulty, snapshot version and height live in that NAME. A crash or
// power cut during a write can leave a complete-looking name over an empty or partial body. derod then fails on
// the next read of that block (Load_BL_FROM_ID errors -> Load_Block_Timestamp panics) far from the cause. The
// write path is consensus code (blockchain/ is under harness/consensus_guard.py), so it is not changed here; this
// tool finds the damage instead, without writing anything (every file is opened O_RDONLY).
//
// For each of the last --last topo records it checks: the record's block has exactly one store entry whose name
// parses; the body deserializes and hashes to its name; name height == body height == record height; the entry's
// snapshot version == the record's State_Version; every tx the block lists has a body that deserializes and hashes
// to its txid.
//
//	go run ./tools/storecheck --data-dir=<COPY of the datadir parent> [--last 2000] [--json]
//	go run ./tools/storecheck --full --data-dir=<APFS CLONE of the datadir parent> [--tip-slack 32] [--json]
//	exit 0 = clean, 3 = problems found, 2 = cannot read the store (or --full refused a live store)
//
// --full (R35 B344/B345, findings BC-01..BC-04) is the full-store gate: every topo record (not only the last window)
// plus every file under bltx_store, and the topo-map's own consistency. It exists because a torn .tx file is not
// a local fault: blockchain.go (HF3 'TX data mismatch') compares a re-included tx with the stored bytes, so every
// later block carrying that txid is rejected for good (BC-01), and the topo-map Write error is ignored on the
// block path (BC-04). --full refuses a live store through the shared store guard (tools/internal/storeguard): it
// must run on a copy, e.g. an APFS clone (cp -c -R).
//
// --tip-slack N (R35 wave-2 verify, storage): a clone of a store derod is still writing can hold topo records for
// blocks whose files were written after cp copied bltx_store (cp -c -R copies bltx_store before topo.map). A
// block_missing among the newest N records is then a clone race, not a store defect: it is moved to tip_race (printed,
// exit 0) instead of problems. Default 0 (every block_missing is a problem); a clone of a stopped node needs none.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/tools/internal/storeguard"
	"github.com/deroproject/derohe/transaction"
)

const toporecord_size = 48 // blockchain/storetopo.go TOPORECORD_SIZE: 32 id + 8 state version + 8 height

type problem struct {
	Kind string `json:"kind"`
	Topo int64  `json:"topo"`
	ID   string `json:"id"`
	Info string `json:"info,omitempty"`
}

type report struct {
	Store        string    `json:"store"`
	Records      int64     `json:"topo_records"`
	From         int64     `json:"from_topo"`
	Checked      int       `json:"blocks_checked"`
	Placeholders int64     `json:"placeholder_records"` // state present, block pruned (zero id over a state version)
	TxsSeen      int       `json:"txs_checked"`
	Problems     []problem `json:"problems"`
	TipRace      []problem `json:"tip_race,omitempty"` // block_missing within --tip-slack of the newest record
	Full         *census   `json:"full,omitempty"`
}

// apply_tip_slack moves block_missing problems among the newest slack topo records to TipRace (see --tip-slack). Pure.
// R36 B344: a tx_missing of a block among those records is the same race (cp copied that tx's bltx_store/xx/yy
// directory before derod wrote the file; the 2026-11-28 node-1 clone: the one tx_missing at topo 7,966,157 exists in
// the live store with mtime 11:13Z, the copy started 10:29Z), so it moves too; every other kind stays a problem.
func apply_tip_slack(rep *report, slack int64) {
	if slack <= 0 {
		return
	}
	keep := rep.Problems[:0]
	for _, p := range rep.Problems {
		if (p.Kind == "block_missing" || p.Kind == "tx_missing") && p.Topo >= rep.Records-slack {
			rep.TipRace = append(rep.TipRace, p)
			continue
		}
		keep = append(keep, p)
	}
	rep.Problems = keep
}

// census is what --full counts besides the problems (R35 B344/B345/B382)
type census struct {
	TxFiles         int   `json:"tx_files"`
	BlockFiles      int   `json:"block_files"`
	OtherFiles      int   `json:"other_files"`
	FirstTopo       int64 `json:"first_block_topo"` // the first record that names a block: the prune / bootstrap floor (-1: none)
	SideBlocks      int   `json:"side_block_files"` // block files whose id is in no topo record
	TxsSideOnly     int   `json:"txs_only_in_side_blocks"`
	TxsUnreferenced int   `json:"tx_files_unreferenced"` // listed by no stored block (pruned history or a pool tx)
}

type record struct {
	id      [32]byte
	version uint64
	height  int64
}

func read_record(f *os.File, i int64) (r record, err error) {
	var b [toporecord_size]byte
	if _, err = f.ReadAt(b[:], i*toporecord_size); err != nil {
		return
	}
	copy(r.id[:], b[:32])
	r.version = binary.LittleEndian.Uint64(b[32:])
	r.height = int64(binary.LittleEndian.Uint64(b[40:]))
	return
}

func (r record) clean() bool { return r.version == 0 && r.id == [32]byte{} }

// placeholder is a "state present, block pruned" record: a zero id over a state version (fastsync writes one per
// topoheight below its bootstrap point, p2p/chain_bootstrap.go and p2p/bootstrap_pipeline.go; pruning leaves the same)
func (r record) placeholder() bool { return r.version != 0 && r.id == [32]byte{} }

// block_entries lists bltx_store/<h0>/<h1>/<hex>.block_<difficulty>_<version>_<height> names (storefs.getpath)
func block_entries(store string, id [32]byte) ([]string, error) {
	dir := filepath.Join(store, "bltx_store", fmt.Sprintf("%02x", id[0]), fmt.Sprintf("%02x", id[1]))
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	prefix := fmt.Sprintf("%x.block", id[:])
	var out []string
	for {
		names, err := d.Readdirnames(1024)
		for _, n := range names {
			if strings.HasPrefix(n, prefix) {
				out = append(out, filepath.Join(dir, n))
			}
		}
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

// parse_name returns (difficulty, version, height) from a block entry name; storefs panics on anything else
func parse_name(path string) (diff string, version uint64, height uint64, err error) {
	parts := strings.Split(filepath.Base(path), "_")
	if len(parts) != 4 {
		return "", 0, 0, fmt.Errorf("name has %d parts, want 4", len(parts))
	}
	if version, err = strconv.ParseUint(parts[2], 10, 64); err != nil {
		return
	}
	if height, err = strconv.ParseUint(parts[3], 10, 64); err != nil {
		return
	}
	return parts[1], version, height, nil
}

func read_tx(store string, h [32]byte) ([]byte, error) {
	legacy := filepath.Join(store, "bltx_store", fmt.Sprintf("%02x", h[0]), fmt.Sprintf("%02x", h[1]), fmt.Sprintf("%x.tx", h[:]))
	if b, err := os.ReadFile(legacy); err == nil {
		return b, nil
	}
	return os.ReadFile(filepath.Join(store, "bltx_store", fmt.Sprintf("%02x", h[16]), fmt.Sprintf("%02x", h[17]), fmt.Sprintf("%x.tx", h[:])))
}

// decode_tx / decode_block deserialize with a recover: Transaction.Deserialize has panic paths (R35 CPT35-03), and a
// torn body must be reported, not crash the scan
func decode_tx(raw []byte) (tx transaction.Transaction, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("deserialize panicked: %v", r)
		}
	}()
	err = tx.Deserialize(raw)
	return
}

// roundtrips is whether a decoded tx re-serializes to exactly raw (with a recover: Serialize panics on some decoded
// bodies). derod stores tx.Serialize() bytes, so a stored body always round-trips. A body cut inside its proof
// decodes WITHOUT error and keeps its txid (GetHash covers no proof; R35 transaction/r35_deserialize_panics_test.go),
// so decode + hash alone cannot see that tear: this byte compare does.
func roundtrips(tx *transaction.Transaction, raw []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return bytes.Equal(tx.Serialize(), raw)
}

func block_roundtrips(bl *block.Block, raw []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return bytes.Equal(bl.Serialize(), raw)
}

func decode_block(raw []byte) (bl block.Block, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("deserialize panicked: %v", r)
		}
	}()
	err = bl.Deserialize(raw)
	return
}

// check scans the newest `last` non-clean topo records of the store directory (the one holding topo.map)
func check(store string, last int64) (rep report, err error) {
	rep.Store = store
	f, err := os.Open(filepath.Join(store, "topo.map")) // O_RDONLY
	if err != nil {
		return rep, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return rep, err
	}
	n := st.Size() / toporecord_size
	for n > 0 { // the same trailing-clean rule as storetopofs.Count
		r, err := read_record(f, n-1)
		if err != nil {
			return rep, err
		}
		if !r.clean() {
			break
		}
		n--
	}
	rep.Records = n
	from := n - last
	if from < 0 {
		from = 0
	}
	rep.From = from
	add := func(kind string, topo int64, id []byte, info string) {
		rep.Problems = append(rep.Problems, problem{Kind: kind, Topo: topo, ID: hex.EncodeToString(id), Info: info})
	}
	for topo := from; topo < n; topo++ {
		r, err := read_record(f, topo)
		if err != nil {
			return rep, err
		}
		if r.clean() {
			continue // pruned or not yet written: nothing to check
		}
		if r.placeholder() {
			rep.Placeholders++
			continue // no block is kept for it
		}
		rep.Checked++
		entries, err := block_entries(store, r.id)
		if err != nil || len(entries) == 0 {
			add("block_missing", topo, r.id[:], fmt.Sprint(err))
			continue
		}
		if len(entries) > 1 {
			add("block_duplicate_entries", topo, r.id[:], strconv.Itoa(len(entries)))
		}
		_, version, height, err := parse_name(entries[0])
		if err != nil {
			add("block_bad_name", topo, r.id[:], err.Error())
			continue
		}
		body, err := os.ReadFile(entries[0])
		if err != nil {
			add("block_unreadable", topo, r.id[:], err.Error())
			continue
		}
		bl, err := decode_block(body)
		if err != nil {
			add("block_torn", topo, r.id[:], fmt.Sprintf("%d bytes: %s", len(body), err))
			continue
		}
		if h := bl.GetHash(); h != r.id {
			add("block_hash_mismatch", topo, r.id[:], h.String())
			continue
		}
		if !block_roundtrips(&bl, body) {
			add("block_torn", topo, r.id[:], fmt.Sprintf("%d bytes: decodes but does not re-serialize to itself", len(body)))
			continue
		}
		if height != bl.Height || int64(bl.Height) != r.height {
			add("height_mismatch", topo, r.id[:], fmt.Sprintf("name %d body %d record %d", height, bl.Height, r.height))
		}
		if version != r.version {
			add("version_mismatch", topo, r.id[:], fmt.Sprintf("entry %d record %d", version, r.version))
		}
		for _, txid := range bl.Tx_hashes {
			rep.TxsSeen++
			raw, err := read_tx(store, txid)
			if err != nil {
				add("tx_missing", topo, txid[:], err.Error())
				continue
			}
			tx, err := decode_tx(raw)
			if err != nil {
				add("tx_torn", topo, txid[:], fmt.Sprintf("%d bytes: %s", len(raw), err))
				continue
			}
			if h := tx.GetHash(); h != txid {
				add("tx_hash_mismatch", topo, txid[:], h.String())
			} else if !roundtrips(&tx, raw) {
				add("tx_torn", topo, txid[:], fmt.Sprintf("%d bytes: decodes but does not re-serialize to itself", len(raw)))
			}
		}
	}
	return rep, nil
}

// full_check is --full: every topo record through check, then the topo-map consistency over all records and every
// file under bltx_store. Problems (exit 3):
//
//	topo_hole            a clean record between the first and the last non-clean one (a lost Topo_store.Write, BC-04)
//	topo_duplicate_id    one block id in two topo records
//	topo_height_regress  a record's height is below the previous non-clean record's height
//	topo_version_regress a record's state version is below the previous non-clean record's version
//	tx_file_torn         a .tx body that is empty, does not deserialize, or does not re-serialize to itself (a cut
//	                     inside the proof decodes with the right txid) (BC-01: blocks re-including it are rejected)
//	tx_file_hash_mismatch a .tx body whose txid is not its name
//	tx_file_misplaced    a .tx in neither the h[16]/h[17] directory nor the legacy h[0]/h[1] one
//	block_file_torn / block_file_hash_mismatch / block_file_bad_name / block_file_height_mismatch: the same for every
//	                     block file, side blocks included
func full_check(store string) (rep report, err error) {
	if rep, err = check(store, 1<<62); err != nil {
		return rep, err
	}
	c := &census{FirstTopo: -1}
	rep.Full = c
	add := func(kind string, topo int64, id []byte, info string) {
		rep.Problems = append(rep.Problems, problem{Kind: kind, Topo: topo, ID: hex.EncodeToString(id), Info: info})
	}
	f, err := os.Open(filepath.Join(store, "topo.map")) // O_RDONLY (the full walk)
	if err != nil {
		return rep, err
	}
	defer f.Close()
	in_topo := map[[32]byte]int64{}
	var prev record
	have_prev, have_real, last_clean := false, false, int64(-1)
	for topo := int64(0); topo < rep.Records; topo++ {
		r, err := read_record(f, topo)
		if err != nil {
			return rep, err
		}
		if r.clean() {
			if have_prev {
				last_clean = topo
			}
			continue
		}
		if r.placeholder() {
			if last_clean >= 0 {
				add("topo_hole", last_clean, nil, fmt.Sprintf("clean record(s) ending at topo %d inside the written range", last_clean))
				last_clean = -1
			}
			have_prev = true
			continue // no id, no height: the regress and duplicate rules apply to real records only
		}
		if c.FirstTopo < 0 {
			c.FirstTopo = topo
		}
		if last_clean >= 0 {
			add("topo_hole", last_clean, nil, fmt.Sprintf("clean record(s) ending at topo %d inside the written range", last_clean))
			last_clean = -1
		}
		if t, ok := in_topo[r.id]; ok {
			add("topo_duplicate_id", topo, r.id[:], fmt.Sprintf("also at topo %d", t))
		} else {
			in_topo[r.id] = topo
		}
		if have_real && r.height < prev.height {
			add("topo_height_regress", topo, r.id[:], fmt.Sprintf("height %d after %d", r.height, prev.height))
		}
		if have_real && r.version < prev.version {
			add("topo_version_regress", topo, r.id[:], fmt.Sprintf("version %d after %d", r.version, prev.version))
		}
		prev, have_prev, have_real = r, true, true
	}

	topo_txs := map[[32]byte]bool{} // txids listed by topo-ordered blocks
	side_txs := map[[32]byte]bool{} // txids listed by side blocks
	tx_files := map[[32]byte]bool{}
	root := filepath.Join(store, "bltx_store")
	werr := filepath.Walk(root, func(path string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.IsDir() {
			return nil
		}
		name := fi.Name()
		rel, _ := filepath.Rel(root, path)
		dirs := strings.Split(filepath.Dir(rel), string(filepath.Separator))
		switch {
		case strings.HasSuffix(name, ".tx"):
			c.TxFiles++
			var h [32]byte
			hb, herr := hex.DecodeString(strings.TrimSuffix(name, ".tx"))
			if herr != nil || len(hb) != 32 {
				add("tx_file_bad_name", -1, nil, rel)
				return nil
			}
			copy(h[:], hb)
			tx_files[h] = true
			if len(dirs) != 2 || !((dirs[0] == fmt.Sprintf("%02x", h[16]) && dirs[1] == fmt.Sprintf("%02x", h[17])) ||
				(dirs[0] == fmt.Sprintf("%02x", h[0]) && dirs[1] == fmt.Sprintf("%02x", h[1]))) {
				add("tx_file_misplaced", -1, h[:], rel)
			}
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				add("tx_file_unreadable", -1, h[:], rerr.Error())
				return nil
			}
			tx, derr := decode_tx(raw)
			if len(raw) == 0 || derr != nil {
				add("tx_file_torn", -1, h[:], fmt.Sprintf("%d bytes: %v", len(raw), derr))
				return nil
			}
			if got := tx.GetHash(); got != h {
				add("tx_file_hash_mismatch", -1, h[:], got.String())
			} else if !roundtrips(&tx, raw) {
				add("tx_file_torn", -1, h[:], fmt.Sprintf("%d bytes: decodes but does not re-serialize to itself", len(raw)))
			}
		case strings.Contains(name, ".block"):
			c.BlockFiles++
			var h [32]byte
			hb, herr := hex.DecodeString(name[:strings.Index(name, ".block")])
			_, _, height, nerr := parse_name(path)
			if herr != nil || len(hb) != 32 || nerr != nil {
				add("block_file_bad_name", -1, nil, rel)
				return nil
			}
			copy(h[:], hb)
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				add("block_file_unreadable", -1, h[:], rerr.Error())
				return nil
			}
			bl, derr := decode_block(raw)
			if derr != nil {
				add("block_file_torn", -1, h[:], fmt.Sprintf("%d bytes: %v", len(raw), derr))
				return nil
			}
			if got := bl.GetHash(); got != h {
				add("block_file_hash_mismatch", -1, h[:], got.String())
				return nil
			}
			if !block_roundtrips(&bl, raw) {
				add("block_file_torn", -1, h[:], fmt.Sprintf("%d bytes: decodes but does not re-serialize to itself", len(raw)))
				return nil
			}
			if bl.Height != height {
				add("block_file_height_mismatch", -1, h[:], fmt.Sprintf("name %d body %d", height, bl.Height))
			}
			_, main := in_topo[h]
			if !main {
				c.SideBlocks++
			}
			for _, txid := range bl.Tx_hashes {
				if main {
					topo_txs[txid] = true
				} else {
					side_txs[txid] = true
				}
			}
		default:
			c.OtherFiles++
		}
		return nil
	})
	if werr != nil {
		return rep, werr
	}
	for h := range side_txs {
		if !topo_txs[h] && tx_files[h] {
			c.TxsSideOnly++
		}
	}
	for h := range tx_files {
		if !topo_txs[h] && !side_txs[h] {
			c.TxsUnreferenced++
		}
	}
	return rep, nil
}

// refuse_live is the store guard of --full (a test replaces it)
var refuse_live = storeguard.Refuse

func main() { os.Exit(run(os.Args[1:])) }

// run is main without the exit, so a test can drive the flags and the guard
func run(args []string) int {
	fs := flag.NewFlagSet("storecheck", flag.ContinueOnError)
	dir := fs.String("data-dir", "", "datadir parent (the one derod's --data-dir names); use a COPY of a live node's")
	net := fs.String("network", "mainnet", "store subdirectory")
	last := fs.Int64("last", 2000, "how many of the newest topo records to check")
	asjson := fs.Bool("json", false, "print the full JSON report")
	fullf := fs.Bool("full", false, "full-store gate: every topo record, the topo-map consistency and every bltx_store file (a copy only)")
	slack := fs.Int64("tip-slack", 0, "a block_missing among the newest N topo records is a clone race (tip_race, exit 0), not a problem")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "storecheck: --data-dir is required")
		return 2
	}
	var rep report
	var err error
	if *fullf {
		if gerr := refuse_live(*dir); gerr != nil {
			fmt.Fprintln(os.Stderr, "storecheck --full:", gerr)
			return 2
		}
		rep, err = full_check(filepath.Join(*dir, *net))
	} else {
		rep, err = check(filepath.Join(*dir, *net), *last)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "storecheck:", err)
		return 2
	}
	apply_tip_slack(&rep, *slack)
	if *asjson {
		b, _ := json.MarshalIndent(rep, "", " ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("storecheck: %d topo records (%d placeholders), checked %d blocks (from topo %d) and %d txs: %d problem(s)\n",
			rep.Records, rep.Placeholders, rep.Checked, rep.From, rep.TxsSeen, len(rep.Problems))
		if c := rep.Full; c != nil {
			fmt.Printf("storecheck --full: %d tx files, %d block files (%d side), %d other, first block topo %d, "+
				"%d txs only in side blocks, %d tx files listed by no stored block\n",
				c.TxFiles, c.BlockFiles, c.SideBlocks, c.OtherFiles, c.FirstTopo, c.TxsSideOnly, c.TxsUnreferenced)
		}
		for _, p := range rep.Problems {
			fmt.Printf("  %s topo=%d id=%s %s\n", p.Kind, p.Topo, p.ID, p.Info)
		}
		for _, p := range rep.TipRace {
			fmt.Printf("  tip_race (not a problem: within --tip-slack %d of the newest record) %s topo=%d id=%s\n", *slack, p.Kind, p.Topo, p.ID)
		}
	}
	if len(rep.Problems) > 0 {
		return 3
	}
	return 0
}
