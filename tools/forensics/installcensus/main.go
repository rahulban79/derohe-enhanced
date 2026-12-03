// Command installcensus is the R36 B311 census of failed SC installs in held data (rft §7 B311). Read-only, on an
// APFS CLONE of a replayed forensic datadir only (never a node store; tools/internal/storeguard).
//
//	FORENSICS_STORE_COPY_OK=<abs clone>/balances installcensus -datadir <abs clone> -bodies B.jsonl -blobs D1:D2 \
//	    -held-from 7453291 -expect-topo 7498540 [-out rows.jsonl]
//
// B.jsonl lists the window's SC transactions ({"txid","sha256","carrier_height"}, one per line; from the dataset's
// derived/txs.jsonl.gz). For each body (content address re-hashed, TXID re-derived by the node's own decoder) the tool
// reads SC_ACTION from SCDATA. For an SC_INSTALL the SCID is the TXID (blockchain/transaction_execute.go); the install
// took effect iff the SC meta tree of the clone's END state (its last topo record, which must equal -expect-topo)
// holds the key dvm.SC_Meta_Key(TXID). An SCID equal to a TXID can never be installed later by another tx, so no meta
// key at the end state means the install failed. The failure path is classified from the tx alone:
//
//	no_code          SC_ACTION install without a non-empty SCCODE string            (break before any write)
//	parse_fail       dvm.ParseSmartContract rejects the code -> ErrorRevert path   (refund to the signer if the ring is 2)
//	init_fail        the code parses but nothing was installed -> the install case's early return before ErrorRevert:
//	                 the DERO deposit is neither credited to the SC nor refunded (destroyed), the fee is kept (B311)
//
// Output, one JSON line per SC tx: txid, carrier height, action, deposit (sum of the SCID-zero payloads' BurnValue,
// the DERO incoming_value), fee, ring size, installed, class. The harness aggregator writes counts and amounts only.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/tools/internal/storeguard"
	"github.com/deroproject/derohe/transaction"
	"github.com/deroproject/graviton"
)

var checkCopy = storeguard.CheckCopy

type body struct {
	TXID   string `json:"txid"`
	SHA256 string `json:"sha256"`
	Height int64  `json:"carrier_height"`
}

type row struct {
	TXID      string `json:"txid"`
	Height    int64  `json:"carrier_height"`
	Held      bool   `json:"state_held"`
	Action    string `json:"action"`
	Deposit   uint64 `json:"deposit"`
	Fee       uint64 `json:"fee"`
	Ring      uint64 `json:"ring_size"`
	SCID      string `json:"scid,omitempty"`
	Installed *bool  `json:"installed,omitempty"`
	Class     string `json:"class"`
	Error     string `json:"error,omitempty"`
}

// txFacts is what the census needs from one SC tx (pure decode, no state).
type txFacts struct {
	scid               crypto.Hash // the SC the tx addresses: the TXID for an install, SCDATA SCID for a call
	action             string      // "install", "call", "none", "other"
	hasCode, parseOK   bool
	deposit, fee, ring uint64
}

func facts(tx *transaction.Transaction, txid crypto.Hash) (f txFacts) {
	f.fee = tx.Fees()
	var zero crypto.Hash
	for i := range tx.Payloads {
		if tx.Payloads[i].SCID == zero {
			f.deposit += tx.Payloads[i].BurnValue
		}
		if i == 0 {
			f.ring = tx.Payloads[i].Statement.RingSize
		}
	}
	if !tx.SCDATA.Has(rpc.SCACTION, rpc.DataUint64) {
		f.action = "none"
		return
	}
	switch rpc.SC_ACTION(tx.SCDATA.Value(rpc.SCACTION, rpc.DataUint64).(uint64)) {
	case rpc.SC_INSTALL:
		f.action = "install"
		f.scid = txid
	case rpc.SC_CALL:
		f.action = "call"
		if tx.SCDATA.Has(rpc.SCID, rpc.DataHash) {
			f.scid = tx.SCDATA.Value(rpc.SCID, rpc.DataHash).(crypto.Hash)
		}
		return
	default:
		f.action = "other"
		return
	}
	if tx.SCDATA.Has(rpc.SCCODE, rpc.DataString) {
		if code := tx.SCDATA.Value(rpc.SCCODE, rpc.DataString).(string); code != "" {
			f.hasCode = true
			_, _, err := dvm.ParseSmartContract(code)
			f.parseOK = err == nil
		}
	}
	return
}

// classify names the outcome of one SC tx given its facts and whether its SCID is installed at the end state (pure).
func classify(f txFacts, held, installed bool) string {
	if f.action != "install" {
		return "not_install"
	}
	if !held {
		return "not_decidable_no_state"
	}
	if installed {
		return "installed"
	}
	if !f.hasCode {
		return "no_code"
	}
	if !f.parseOK {
		return "parse_fail"
	}
	return "init_fail"
}

func readBlob(dirs []string, sha string) ([]byte, error) {
	for _, d := range dirs {
		b, err := os.ReadFile(filepath.Join(d, sha))
		if err != nil {
			continue
		}
		if h := sha256.Sum256(b); hex.EncodeToString(h[:]) != sha {
			return nil, fmt.Errorf("blob %s: content SHA-256 mismatch", sha[:16])
		}
		return b, nil
	}
	return nil, fmt.Errorf("blob %s not found", sha[:16])
}

func lastTopo(datadir string) (topo int64, version uint64, err error) {
	b, err := os.ReadFile(filepath.Join(datadir, "topo.map"))
	if err != nil {
		return
	}
	var zero [32]byte
	for i := int64(len(b))/48 - 1; i >= 0; i-- {
		r := b[i*48 : (i+1)*48]
		var id [32]byte
		copy(id[:], r[:32])
		if id != zero {
			return i, binary.LittleEndian.Uint64(r[32:40]), nil
		}
	}
	return 0, 0, fmt.Errorf("topo.map holds no record")
}

// openAt opens the clone's balances store at the state version of topo `at` (its topo.map record).
func openAt(datadir string, at int64) (*graviton.Snapshot, error) {
	abs, err := filepath.Abs(datadir)
	if err != nil {
		return nil, err
	}
	bal := filepath.Join(abs, "balances")
	if _, err := checkCopy(bal, "FORENSICS_STORE_COPY_OK"); err != nil {
		return nil, err
	}
	if _, err := checkCopy(abs, ""); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(abs, "topo.map"))
	if err != nil {
		return nil, err
	}
	if at < 0 || (at+1)*48 > int64(len(b)) {
		return nil, fmt.Errorf("topo %d is not in the clone's topo.map", at)
	}
	r := b[at*48 : (at+1)*48]
	var zero [32]byte
	var id [32]byte
	copy(id[:], r[:32])
	if id == zero {
		return nil, fmt.Errorf("topo %d has no committed record in the clone", at)
	}
	store, err := graviton.NewDiskStore(bal)
	if err != nil {
		return nil, err
	}
	return store.LoadSnapshot(binary.LittleEndian.Uint64(r[32:40]))
}

// scBalance is the DERO balance of an SC in a snapshot (dvm.LoadSCAssetValue: data tree key = the zero asset hash,
// 8 bytes big-endian; an absent tree or key is "absent", never 0).
func scBalance(ss *graviton.Snapshot, scid crypto.Hash) (uint64, bool) {
	t, err := ss.GetTree(string(scid[:]))
	if err != nil {
		return 0, false
	}
	var zero crypto.Hash
	v, err := t.Get(zero[:])
	if err != nil {
		return 0, false
	}
	if len(v) == 0 {
		return 0, true
	}
	if len(v) != 8 {
		return 0, false
	}
	return binary.BigEndian.Uint64(v), true
}

// metaLookup opens the clone's end state and returns a function telling whether an SCID has an SC meta key.
func metaLookup(datadir string, expectTopo int64) (func(crypto.Hash) bool, error) {
	abs, err := filepath.Abs(datadir)
	if err != nil {
		return nil, err
	}
	bal := filepath.Join(abs, "balances")
	if _, err := checkCopy(bal, "FORENSICS_STORE_COPY_OK"); err != nil {
		return nil, err
	}
	if _, err := checkCopy(abs, ""); err != nil {
		return nil, err
	}
	topo, version, err := lastTopo(abs)
	if err != nil {
		return nil, err
	}
	if topo != expectTopo {
		return nil, fmt.Errorf("clone end topo %d != expected %d", topo, expectTopo)
	}
	store, err := graviton.NewDiskStore(bal)
	if err != nil {
		return nil, err
	}
	ss, err := store.LoadSnapshot(version)
	if err != nil {
		return nil, err
	}
	meta, err := ss.GetTree(config.SC_META)
	if err != nil {
		return nil, err
	}
	return func(scid crypto.Hash) bool { _, e := meta.Get(dvm.SC_Meta_Key(scid)); return e == nil }, nil
}

func census(bodies []body, dirs []string, heldFrom int64, has func(crypto.Hash) bool) (rows []row) {
	for _, b := range bodies {
		r := row{TXID: b.TXID, Height: b.Height, Held: b.Height >= heldFrom}
		raw, err := readBlob(dirs, b.SHA256)
		var tx transaction.Transaction
		if err == nil {
			err = tx.Deserialize(raw)
		}
		if err == nil {
			if h := tx.GetHash(); hex.EncodeToString(h[:]) != b.TXID {
				err = fmt.Errorf("TXID mismatch")
			}
		}
		if err != nil {
			r.Class, r.Error = "error", err.Error()
			rows = append(rows, r)
			continue
		}
		f := facts(&tx, tx.GetHash())
		r.Action, r.Deposit, r.Fee, r.Ring = f.action, f.deposit, f.fee, f.ring
		if f.scid != (crypto.Hash{}) {
			r.SCID = hex.EncodeToString(f.scid[:])
		}
		inst := false
		if f.action == "install" && r.Held {
			inst = has(tx.GetHash())
			r.Installed = &inst
		}
		r.Class = classify(f, r.Held, inst)
		rows = append(rows, r)
	}
	return
}

func main() {
	datadir := flag.String("datadir", "", "the CLONED replayed datadir (balances/ and topo.map)")
	bodiesF := flag.String("bodies", "", "JSONL of {txid, sha256, carrier_height}")
	blobs := flag.String("blobs", "", "colon-separated content-addressed blob dirs")
	heldFrom := flag.Int64("held-from", 7453291, "first carrier height whose pre-state the clone holds")
	expectTopo := flag.Int64("expect-topo", 7498540, "the clone's end topo (end-state checked by the replay)")
	out := flag.String("out", "", "rows JSONL (default stdout)")
	balAt := flag.Int64("balances-at", -1, "instead of the census: print the DERO balance at this topo of every SCID read from -bodies (one hex SCID per line)")
	flag.Parse()
	if *balAt >= 0 && *datadir != "" && *bodiesF != "" {
		ss, err := openAt(*datadir, *balAt)
		if err != nil {
			fmt.Fprintln(os.Stderr, "installcensus:", err)
			os.Exit(1)
		}
		raw, err := os.ReadFile(*bodiesF)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		enc := json.NewEncoder(os.Stdout)
		for _, l := range strings.Fields(string(raw)) {
			var scid crypto.Hash
			if b, err := hex.DecodeString(l); err != nil || len(b) != 32 {
				fmt.Fprintln(os.Stderr, "bad scid line")
				os.Exit(1)
			} else {
				copy(scid[:], b)
			}
			v, ok := scBalance(ss, scid)
			enc.Encode(map[string]interface{}{"scid": l, "topo": *balAt, "balance": v, "present": ok})
		}
		return
	}
	if *datadir == "" || *bodiesF == "" || *blobs == "" {
		fmt.Fprintln(os.Stderr, "usage: see the package comment")
		os.Exit(2)
	}
	f, err := os.Open(*bodiesF)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var bodies []body
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var b body
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		if err := json.Unmarshal(sc.Bytes(), &b); err != nil {
			fmt.Fprintln(os.Stderr, "bodies:", err)
			os.Exit(1)
		}
		bodies = append(bodies, b)
	}
	f.Close()
	has, err := metaLookup(*datadir, *expectTopo)
	if err != nil {
		fmt.Fprintln(os.Stderr, "installcensus:", err)
		os.Exit(1)
	}
	w := os.Stdout
	if *out != "" {
		if w, err = os.Create(*out); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer w.Close()
	}
	enc := json.NewEncoder(w)
	bad := 0
	for _, r := range census(bodies, strings.Split(*blobs, ":"), *heldFrom, has) {
		enc.Encode(r)
		if r.Class == "error" {
			bad++
		}
	}
	if bad > 0 {
		fmt.Fprintf(os.Stderr, "installcensus: %d bodies failed to decode\n", bad)
		os.Exit(3)
	}
}
