package blockchain

// R34 GT-B45 (dvm-perf MAINNET-REPLAY): every smart-contract install and call mined on a CLONED mainnet datadir,
// from the pruned height to the clone's tip, is executed twice through the chain's own code (process_transaction,
// process_transaction_sc, install_hardcoded_contracts, process_miner_transaction, as Add_Complete_Block runs them):
// once with dvm.r34Legacy = true (the pre-R34 DVM code paths) and once with r34Legacy = false (the R34 DVM-P1..P9
// fast paths, caches warm across the whole replay, as on a running node). Per SC tx it compares the result
// (gas, error text), the DVM outcome the chain logs (gascompute, gasstorage, error, recover text) and the merkle hash
// of every tree the block touches (balance tree, SC meta tree, every SC data/balance tree in the block's change cache)
// right after the tx; per block it compares the end state, and checks that the replay reproduces the STORED
// post-block state of the clone (fidelity: the replay is the chain's execution, not an approximation of it).
//
// Never reads state below the pruned height: a block is replayed only if its parent state is at or above
// DERO_R34_REPLAY_FROM (default 7,498,540) and every SC tx in it references a state height at or above it too
// (Expand_Transaction_NonCoinbase loads the tx's reference snapshot); other blocks are counted as skipped.
//
// Gated: skipped unless DERO_R34_REPLAY_DATADIR names a CLONED datadir (the parent of mainnet/, never the live one).
//   DERO_R34_REPLAY_DATADIR=/private/tmp/r34replay_data DERO_R34_REPLAY_OUT=<dir> \
//     nice -n 15 go test ./blockchain -run TestR34MainnetReplay -count=1 -timeout 0 -v
// Optional: DERO_R34_REPLAY_FROM (lowest parent-state height), DERO_R34_REPLAY_MAX_BLOCKS (replay only the first N
// SC blocks; for the mutation runs).
// Mutation controls (run in a scratch worktree, never committed; each must FAIL, which also proves the linkname
// below reaches dvm.r34Legacy): M1 dvm.go DVM-P5 `return v.ValueUint64` -> `return v.ValueUint64 ^ 1`;
// M2 dvm.go DVM-P9 internal-call argument `.(uint64)` -> `.(uint64) + 1`.
// R34 result (clone of 2026-11-19, tip 7,926,395): 427,855 blocks scanned, 1,022 SC txs (157 installs, 865 calls)
// in 807 blocks, 1,022 identical (1,019 byte-identical; 3 differ only inside an embedded Go stack), 807/807 blocks
// reproduce the stored state; M1 751 and M2 136 mismatched.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	_ "unsafe" // go:linkname

	"github.com/go-logr/logr"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
	"github.com/deroproject/graviton"
)

//go:linkname r34ReplayLegacy github.com/deroproject/derohe/dvm.r34Legacy
var r34ReplayLegacy bool

// ---- a logr sink that keeps what process_transaction_sc logs (the DVM outcome is only visible there)

type r34LogSink struct {
	mu  *sync.Mutex
	buf *[]string
	kv  []interface{}
}

func (s r34LogSink) Init(logr.RuntimeInfo)  {}
func (s r34LogSink) Enabled(level int) bool { return true }
func (s r34LogSink) record(msg string, kv []interface{}) {
	all := append(append([]interface{}{}, s.kv...), kv...)
	parts := []string{strings.TrimSpace(msg)}
	for i := 0; i+1 < len(all); i += 2 {
		k := fmt.Sprint(all[i])
		if k == "stack" || k == "scdata" || k == "txid" { // a stack carries goroutine ids / addresses; scdata and txid are the tx's own
			continue
		}
		parts = append(parts, k+"="+r34Hex64.ReplaceAllStringFunc(fmt.Sprintf("%v", all[i+1]), func(h string) string { return h[:12] + "~" }))
	}
	s.mu.Lock()
	*s.buf = append(*s.buf, strings.Join(parts, " "))
	s.mu.Unlock()
}
func (s r34LogSink) Info(level int, msg string, kv ...interface{}) { s.record(msg, kv) }
func (s r34LogSink) Error(err error, msg string, kv ...interface{}) {
	s.record("ERROR "+msg, append([]interface{}{"err", err}, kv...))
}
func (s r34LogSink) WithValues(kv ...interface{}) logr.LogSink {
	s.kv = append(append([]interface{}{}, s.kv...), kv...)
	return s
}
func (s r34LogSink) WithName(string) logr.LogSink { return s }

// r34ReplaySCNanos accumulates the wall time of process_transaction_sc inside r34ReplayBlock (r35 GT-B150 NODE-SHARE;
// the replay is serial, so it is the SC execution's time on one core).
var r34ReplaySCNanos int64

var r34Hex64 = regexp.MustCompile(`[0-9a-f]{64}`) // full ids are shortened to 12-hex prefixes in the records

// ---- records

type r34TxOut struct {
	Txid       string   `json:"txid"` // 12-hex prefix
	Height     uint64   `json:"height"`
	Action     string   `json:"action"`
	SCID       string   `json:"scid,omitempty"`
	Entrypoint string   `json:"entrypoint,omitempty"`
	Gas        uint64   `json:"gas"`
	Err        string   `json:"err"`
	GasCompute string   `json:"gascompute"`
	GasStorage string   `json:"gasstorage"`
	Outcome    string   `json:"outcome"` // ok / revert / error text of the dvm outcome line
	Logs       []string `json:"logs"`
	State      string   `json:"state"` // sha256 over every touched tree's merkle hash, after the tx
	trees      map[string]string
}

type r34BlockOut struct {
	Height uint64
	Txs    []r34TxOut
	End    string
	trees  map[string]string
}

func r34kv(line, key string) string {
	for _, f := range strings.Fields(line) {
		if strings.HasPrefix(f, key+"=") {
			return strings.TrimPrefix(f, key+"=")
		}
	}
	return ""
}

func r34TreeHashes(balance_tree, sc_meta *graviton.Tree, cache map[crypto.Hash]*graviton.Tree) (string, map[string]string) {
	m := map[string]string{}
	h, err := balance_tree.Hash()
	if err != nil {
		panic(err)
	}
	m["balance"] = hex.EncodeToString(h[:])
	if h, err = sc_meta.Hash(); err != nil {
		panic(err)
	}
	m["scmeta"] = hex.EncodeToString(h[:])
	for scid, tree := range cache {
		if tree == nil {
			m["sc:"+scid.String()] = "nil"
			continue
		}
		if h, err = tree.Hash(); err != nil {
			panic(err)
		}
		m["sc:"+scid.String()] = hex.EncodeToString(h[:])
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	d := sha256.New()
	for _, k := range keys {
		d.Write([]byte(k + "=" + m[k] + "\n"))
	}
	return hex.EncodeToString(d.Sum(nil)), m
}

// r34ReplayBlock is the transaction part of Add_Complete_Block (blockchain.go, the `will insert block` section) for
// one block, without the Commit/StoreBlock that follow it.
func r34ReplayBlock(chain *Blockchain, topo int64, sink r34LogSink, buf *[]string, mu *sync.Mutex) (out r34BlockOut, err error) {
	rec, err := chain.Store.Topo_store.Read(topo)
	if err != nil {
		return out, err
	}
	bl_current_hash := crypto.Hash(rec.BLOCK_ID)
	bl_current, err := chain.Load_BL_FROM_ID(bl_current_hash)
	if err != nil {
		return out, err
	}
	out.Height = bl_current.Height
	current_topo_block := bl_current.Height

	record_version, err := chain.ReadBlockSnapshotVersion(bl_current.Tips[0])
	if err != nil {
		return out, err
	}
	ss, err := chain.Store.Balance_store.LoadSnapshot(record_version)
	if err != nil {
		return out, err
	}
	var balance_tree, sc_meta *graviton.Tree
	if balance_tree, err = ss.GetTree(config.BALANCE_TREE); err != nil {
		return out, err
	}
	if sc_meta, err = ss.GetTree(config.SC_META); err != nil {
		return out, err
	}

	fees_collected := uint64(0)
	sc_change_cache := map[crypto.Hash]*graviton.Tree{}
	if err = chain.install_hardcoded_contracts(sc_change_cache, ss, balance_tree, sc_meta, bl_current.Height); err != nil {
		return out, err
	}
	for _, txhash := range bl_current.Tx_hashes {
		tx_bytes, err := chain.Store.Block_tx_store.ReadTX(txhash)
		if err != nil {
			return out, err
		}
		var tx transaction.Transaction
		if err = tx.Deserialize(tx_bytes); err != nil {
			return out, err
		}
		for t := range tx.Payloads {
			if !tx.Payloads[t].SCID.IsZero() {
				if _, ok := sc_change_cache[tx.Payloads[t].SCID]; !ok || bl_current.Height < uint64(globals.Config.MAJOR_HF3_HEIGHT) {
					tree, _ := ss.GetTree(string(tx.Payloads[t].SCID[:]))
					sc_change_cache[tx.Payloads[t].SCID] = tree
				}
			}
		}
		tx_fees := chain.process_transaction(sc_change_cache, tx, balance_tree, bl_current.Height)
		if tx.TransactionType == transaction.SC_TX {
			o := r34TxOut{Txid: txhash.String()[:12], Height: bl_current.Height, Action: "none"}
			if tx.SCDATA.Has(rpc.SCACTION, rpc.DataUint64) {
				switch rpc.SC_ACTION(tx.SCDATA.Value(rpc.SCACTION, rpc.DataUint64).(uint64)) {
				case rpc.SC_INSTALL:
					o.Action = "install"
				case rpc.SC_CALL:
					o.Action = "call"
					if tx.SCDATA.Has(rpc.SCID, rpc.DataHash) {
						s := tx.SCDATA.Value(rpc.SCID, rpc.DataHash).(crypto.Hash)
						o.SCID = s.String()[:12]
					}
					if tx.SCDATA.Has("entrypoint", rpc.DataString) {
						o.Entrypoint = tx.SCDATA.Value("entrypoint", rpc.DataString).(string)
					}
				default:
					o.Action = "other"
				}
			}
			mu.Lock()
			*buf = (*buf)[:0]
			mu.Unlock()
			var scerr error
			sc_t0 := time.Now() // r35 GT-B150 NODE-SHARE: the SC execution time of the replay (test-only accounting)
			tx_fees, scerr = chain.process_transaction_sc(sc_change_cache, ss, bl_current.Height, uint64(current_topo_block), bl_current.Timestamp/1000, bl_current_hash, tx, balance_tree, sc_meta)
			r34ReplaySCNanos += time.Since(sc_t0).Nanoseconds()
			o.Gas = tx_fees
			o.Err = fmt.Sprint(scerr)
			mu.Lock()
			o.Logs = append([]string{}, (*buf)...)
			mu.Unlock()
			for _, l := range o.Logs {
				if strings.HasPrefix(l, "dvm outcome ") {
					o.GasCompute, o.GasStorage = r34kv(l, "gascompute"), r34kv(l, "gasstorage")
					o.Outcome = "ok"
					if i := strings.Index(l, " error="); i >= 0 {
						e := l[i+len(" error="):]
						if j := strings.Index(e, " gascompute="); j >= 0 {
							e = e[:j]
						}
						if e != "<nil>" {
							o.Outcome = "revert: " + e
						}
					}
				}
			}
			o.State, o.trees = r34TreeHashes(balance_tree, sc_meta, sc_change_cache)
			out.Txs = append(out.Txs, o)
		}
		fees_collected += tx_fees
	}
	for scid, v := range sc_change_cache {
		meta_bytes, err := sc_meta.Get(dvm.SC_Meta_Key(scid))
		if err != nil {
			return out, fmt.Errorf("meta of %s: %w", scid.String()[:12], err)
		}
		var meta dvm.SC_META_DATA
		if bl_current.Height < uint64(globals.Config.HF2_HEIGHT) {
			return out, fmt.Errorf("height below HF2")
		}
		if err := meta.UnmarshalBinaryGood(meta_bytes); err != nil {
			return out, err
		}
		if meta.DataHash, err = v.Hash(); err != nil {
			return out, err
		}
		sc_meta.Put(dvm.SC_Meta_Key(scid), meta.MarshalBinaryGood())
	}
	chain.process_miner_transaction(bl_current, bl_current.Height == 0, balance_tree, fees_collected, bl_current.Height)
	out.End, out.trees = r34TreeHashes(balance_tree, sc_meta, sc_change_cache)
	return out, nil
}

// r34Stored is the clone's stored post-block state for the same trees (the fidelity reference).
func r34Stored(chain *Blockchain, topo int64, names map[string]string) (map[string]string, error) {
	rec, err := chain.Store.Topo_store.Read(topo)
	if err != nil {
		return nil, err
	}
	ss, err := chain.Store.Balance_store.LoadSnapshot(rec.State_Version)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for k := range names {
		var tname string
		switch {
		case k == "balance":
			tname = config.BALANCE_TREE
		case k == "scmeta":
			tname = config.SC_META
		default:
			var h crypto.Hash
			b, err := hex.DecodeString(strings.TrimPrefix(k, "sc:"))
			if err != nil || len(b) != 32 {
				return nil, fmt.Errorf("bad tree key %q", k)
			}
			copy(h[:], b)
			tname = string(h[:])
		}
		tree, err := ss.GetTree(tname)
		if err != nil {
			return nil, err
		}
		h, err := tree.Hash()
		if err != nil {
			return nil, err
		}
		m[k] = hex.EncodeToString(h[:])
	}
	return m, nil
}

func r34TxSig(o r34TxOut) string {
	b, _ := json.Marshal(o)
	return string(b)
}

// Some DVM errors embed runtime/debug.Stack() (dvm.go RunSmartContract recover, sc.go Execute_sc_function recover).
// A goroutine stack prints each frame's argument words (heap addresses, different between ANY two executions, legacy
// vs legacy too) and each frame's file:line (a property of the build: the legacy and the R34 interpreter step a
// call line at different source lines of dvm.go). r34CanonText keeps the error text up to the stack and, of the
// stack, the sequence of frame FUNCTION names with the argument words blanked; file:line lines are dropped and
// reported separately (r34StackLines). Records are compared raw and canonical; both counts are reported.
var r34StackHex = regexp.MustCompile(`0x[0-9a-f]+\??`)

func r34CanonText(s string) string {
	i := strings.Index(s, "goroutine ")
	if i < 0 {
		return s
	}
	keep := []string{}
	for _, ln := range strings.Split(s[i:], "\n") {
		if strings.HasPrefix(ln, "\t") {
			continue // file:line +offset
		}
		keep = append(keep, r34StackHex.ReplaceAllString(ln, "0x_"))
	}
	return s[:i] + strings.Join(keep, "|")
}

// r34StackLines is the dvm/ file:line list of a stack-bearing error (for the report)
func r34StackLines(s string) []string {
	out := []string{}
	for _, ln := range strings.Split(s, "\n") {
		if j := strings.Index(ln, "/dvm/"); j >= 0 && strings.HasPrefix(ln, "\t") {
			f := ln[j+1:]
			if k := strings.Index(f, " "); k >= 0 {
				f = f[:k]
			}
			out = append(out, f)
		}
	}
	return out
}

func r34Canon(o r34TxOut) r34TxOut {
	o.Err, o.Outcome = r34CanonText(o.Err), r34CanonText(o.Outcome)
	logs := make([]string, len(o.Logs))
	for i, l := range o.Logs {
		logs[i] = r34CanonText(l)
	}
	o.Logs = logs
	return o
}

func r34Short(s string) string {
	if i := strings.Index(s, "goroutine "); i >= 0 {
		s = s[:i] + "<stack>"
	}
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

func TestR34MainnetReplay(t *testing.T) {
	dir := os.Getenv("DERO_R34_REPLAY_DATADIR")
	if dir == "" {
		t.Skip("set DERO_R34_REPLAY_DATADIR to a CLONED datadir (parent of mainnet/)")
	}
	if strings.Contains(dir, "dero-data") {
		t.Fatalf("refusing a datadir path containing dero-data: use an APFS clone")
	}
	outdir := os.Getenv("DERO_R34_REPLAY_OUT")
	from := int64(7_498_540)
	if v := os.Getenv("DERO_R34_REPLAY_FROM"); v != "" {
		from, _ = strconv.ParseInt(v, 10, 64)
	}
	maxBlocks, _ := strconv.Atoi(os.Getenv("DERO_R34_REPLAY_MAX_BLOCKS"))
	t0 := time.Now()

	old := globals.Arguments
	globals.Arguments = map[string]interface{}{"--data-dir": dir}
	defer func() { globals.Arguments = old }()
	globals.Initialize()
	if !globals.IsMainnet() {
		t.Fatalf("not mainnet")
	}
	chain, err := Blockchain_Start(map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Shutdown()

	var mu sync.Mutex
	var buf []string
	sink := r34LogSink{mu: &mu, buf: &buf}
	savedLogger := logger
	logger = logr.New(sink)
	defer func() { logger = savedLogger }()
	savedLegacy := r34ReplayLegacy
	defer func() { r34ReplayLegacy = savedLegacy }()

	top := chain.Load_TOPO_HEIGHT()
	sum := map[string]interface{}{"from_parent_height": from, "top_topo": top}

	// ---- scan: every block whose parent state is >= from, find its SC txs
	type scBlock struct {
		topo   int64
		nsc    int
		minRef uint64
	}
	var blocks []scBlock
	scanned, sctxs, skippedRef, skippedTxs := 0, 0, 0, 0
	for topo := from + 1; topo <= top; topo++ {
		rec, err := chain.Store.Topo_store.Read(topo)
		if err != nil {
			t.Fatalf("topo %d: %v", topo, err)
		}
		bl, err := chain.Load_BL_FROM_ID(rec.BLOCK_ID)
		if err != nil {
			t.Fatalf("block at topo %d: %v", topo, err)
		}
		if int64(bl.Height) != topo {
			t.Fatalf("topo %d holds height %d: the replay assumes topo == height", topo, bl.Height)
		}
		scanned++
		b := scBlock{topo: topo, minRef: ^uint64(0)}
		for _, h := range bl.Tx_hashes {
			raw, err := chain.Store.Block_tx_store.ReadTX(h)
			if err != nil {
				t.Fatalf("tx %s: %v", h.String()[:12], err)
			}
			var tx transaction.Transaction
			if err = tx.Deserialize(raw); err != nil {
				t.Fatalf("tx %s: %v", h.String()[:12], err)
			}
			if tx.TransactionType == transaction.SC_TX {
				b.nsc++
				if tx.Height < b.minRef {
					b.minRef = tx.Height
				}
			}
		}
		if b.nsc == 0 {
			continue
		}
		sctxs += b.nsc
		if b.minRef < uint64(from) {
			skippedRef++
			skippedTxs += b.nsc
			continue
		}
		blocks = append(blocks, b)
	}
	sum["blocks_scanned"] = scanned
	sum["sc_tx_found"] = sctxs
	sum["sc_blocks"] = len(blocks) + skippedRef
	sum["sc_blocks_skipped_ref_below_from"] = skippedRef
	sum["sc_txs_skipped_ref_below_from"] = skippedTxs
	sum["scan_seconds"] = time.Since(t0).Seconds()
	t.Logf("scan: %d blocks, %d SC txs in %d blocks (%d blocks / %d txs skipped: reference state below %d), %.0f s",
		scanned, sctxs, len(blocks)+skippedRef, skippedRef, skippedTxs, from, time.Since(t0).Seconds())
	if maxBlocks > 0 && maxBlocks < len(blocks) {
		blocks = blocks[:maxBlocks]
		sum["max_blocks"] = maxBlocks
	}

	// ---- replay: legacy then R34, per block
	var lines []string
	streamL, streamR := sha256.New(), sha256.New()
	counts := map[string]int{}
	var mismatches []string
	var fidelity []string
	var stackDiffs []string
	for i, b := range blocks {
		var lo, ro r34BlockOut
		for _, legacy := range []bool{true, false} { // one call site, so the replay's own frame is the same in both stacks
			r34ReplayLegacy = legacy
			o, err := r34ReplayBlock(chain, b.topo, sink, &buf, &mu)
			if err != nil {
				t.Fatalf("replay (legacy=%v) at %d: %v", legacy, b.topo, err)
			}
			if legacy {
				lo = o
			} else {
				ro = o
			}
		}
		counts["blocks_replayed"]++
		if len(lo.Txs) != len(ro.Txs) {
			t.Fatalf("height %d: tx counts differ", b.topo)
		}
		for j := range ro.Txs {
			l, r := lo.Txs[j], ro.Txs[j]
			counts["compared"]++
			counts["action_"+r.Action]++
			if strings.HasPrefix(r.Outcome, "revert") {
				counts["outcome_revert"]++
			} else if r.Outcome == "ok" {
				counts["outcome_ok"]++
			} else {
				counts["outcome_not_logged"]++
			}
			raw := r34TxSig(l) == r34TxSig(r)
			if raw {
				counts["identical_raw"]++
			} else {
				counts["differ_raw_only_in_stack"]++ // corrected below if the canonical records differ too
			}
			if strings.Contains(r.Err, "goroutine ") {
				counts["err_with_stack"]++
			}
			ls, rs := r34TxSig(r34Canon(l)), r34TxSig(r34Canon(r))
			streamL.Write([]byte(ls + "\n"))
			streamR.Write([]byte(rs + "\n"))
			same := ls == rs
			if !same && !raw {
				counts["differ_raw_only_in_stack"]--
			}
			if !raw {
				ll, rl := r34StackLines(l.Err), r34StackLines(r.Err)
				d := []string{}
				for k := 0; k < len(ll) || k < len(rl); k++ {
					var a, c string
					if k < len(ll) {
						a = ll[k]
					}
					if k < len(rl) {
						c = rl[k]
					}
					if a != c {
						d = append(d, a+" -> "+c)
					}
				}
				stackDiffs = append(stackDiffs, fmt.Sprintf("h=%d tx=%s %s: legacy->r34 frame lines %v", r.Height, r.Txid, r34Short(r.Err), d))
			}
			if same {
				counts["identical"]++
			} else {
				counts["mismatched"]++
				diff := []string{}
				for k, v := range r.trees {
					if l.trees[k] != v {
						name := k
						if strings.HasPrefix(k, "sc:") {
							name = k[:15]
						}
						diff = append(diff, name)
					}
				}
				sort.Strings(diff)
				mismatches = append(mismatches, fmt.Sprintf("h=%d tx=%s action=%s entry=%s legacy{gas=%d err=%s gc=%s gs=%s out=%s} r34{gas=%d err=%s gc=%s gs=%s out=%s} trees=%v",
					r.Height, r.Txid, r.Action, r.Entrypoint, l.Gas, r34Short(l.Err), l.GasCompute, l.GasStorage, r34Short(l.Outcome), r.Gas, r34Short(r.Err), r.GasCompute, r.GasStorage, r34Short(r.Outcome), diff))
			}
			line, _ := json.Marshal(map[string]interface{}{"legacy": r34Canon(l), "r34": r34Canon(r), "identical": same, "identical_raw": raw})
			lines = append(lines, string(line))
		}
		if lo.End == ro.End {
			counts["block_end_identical"]++
		} else {
			counts["block_end_mismatched"]++
			mismatches = append(mismatches, fmt.Sprintf("h=%d block end state differs", b.topo))
		}
		stored, err := r34Stored(chain, b.topo, ro.trees)
		if err != nil {
			t.Fatalf("stored state at %d: %v", b.topo, err)
		}
		ok := true
		for k, v := range ro.trees {
			if stored[k] != v {
				ok = false
				name := k
				if strings.HasPrefix(k, "sc:") {
					name = k[:15]
				}
				fidelity = append(fidelity, fmt.Sprintf("h=%d tree=%s replay!=stored", b.topo, name))
			}
		}
		if ok {
			counts["fidelity_blocks_match_stored"]++
		} else {
			counts["fidelity_blocks_differ_from_stored"]++
		}
		if (i+1)%500 == 0 {
			t.Logf("replayed %d/%d SC blocks (height %d), %d txs, %d mismatched, %.0f s", i+1, len(blocks), b.topo, counts["compared"], counts["mismatched"], time.Since(t0).Seconds())
		}
	}
	if len(blocks) > 0 {
		sum["first_replayed_height"] = blocks[0].topo
		sum["last_replayed_height"] = blocks[len(blocks)-1].topo
	}
	sum["counts"] = counts
	sum["mismatches"] = mismatches
	sum["fidelity_failures"] = fidelity
	sum["raw_differences_stack_only"] = stackDiffs
	sum["legacy_stream_sha256"] = hex.EncodeToString(streamL.Sum(nil))
	sum["r34_stream_sha256"] = hex.EncodeToString(streamR.Sum(nil))
	sum["wall_seconds"] = time.Since(t0).Seconds()
	js, _ := json.MarshalIndent(sum, "", " ")
	t.Logf("%s", js)
	if outdir != "" {
		os.MkdirAll(outdir, 0700)
		os.WriteFile(filepath.Join(outdir, "summary.json"), js, 0600)
		os.WriteFile(filepath.Join(outdir, "records.jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0600)
	}
	if len(blocks) > 0 && counts["compared"] == 0 {
		t.Errorf("SC blocks found but no SC tx compared")
	}
	if counts["outcome_not_logged"] > 0 && counts["action_call"]+counts["action_install"] > 0 {
		t.Logf("%d SC txs without a dvm outcome line (txs without SC_ACTION return before it)", counts["outcome_not_logged"])
	}
	if len(mismatches) > 0 {
		t.Errorf("%d legacy-vs-R34 mismatches, first: %s", len(mismatches), mismatches[0])
	}
	if len(fidelity) > 0 {
		t.Errorf("%d replay-vs-stored fidelity failures, first: %s", len(fidelity), fidelity[0])
	}
}
