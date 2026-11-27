package blockchain

// R35 B349 / GT-B150 (finding GT35-04, R35-B14/GT25, R35-P7): the ROLLING replay of the R34 MAINNET-REPLAY. Every
// smart-contract install and call mined from DERO_R35_REPLAY_FROM+1 (default 7,926,396, the first height after the
// R34 replay's clone tip) to the clone's tip is executed twice through the chain's own code (r34ReplayBlock: the
// pre-R34 DVM paths with dvm.r34Legacy = true, then the R34 fast paths), compared tx by tx (gas, error text, DVM
// outcome, every touched tree's merkle hash) and block by block, and the fast-path replay is checked against the
// clone's STORED post-block state (fidelity). Gate: 0 mismatches and 0 fidelity failures. Run it every round on a
// fresh clone; only the window grows.
//
// NODE-SHARE (dropped from GT-B45 without a decision; measured here): the DVM's share of this node's block
// validation over the same window. Denominator: the proof verification of EVERY transaction of every block in the
// window (Verify_Transaction_NonCoinbase, the dominant per-tx cost of Add_Complete_Block; process CPU time from
// getrusage while 4 workers verify) plus the SC execution; numerator: the wall time of process_transaction_sc in the
// serial replay (one core). Nonce/tips checks, non-SC execution, tree hashing and the commit are not in the
// denominator, so the share is an UPPER bound. Reported for both DVM paths, with the fast-path speed-up.
//
// Test-only; changes nothing in consensus code (D-21). Gated: skipped unless DERO_R35_REPLAY_DATADIR names a CLONED
// datadir (the parent of mainnet/) and DERO_R35_REPLAY_CLONE_OK names the same path; a path inside a live store
// (dero-data, node2/data) is refused. Never reads state below 7,498,540.
//
//	DERO_R35_REPLAY_DATADIR=<clone> DERO_R35_REPLAY_CLONE_OK=<clone> DERO_R35_REPLAY_OUT=<dir> \
//	  nice -n 15 go test ./blockchain -run TestR35RollingReplay -count=1 -timeout 0 -v
//
// Optional: DERO_R35_REPLAY_FROM (parent height of the first block), DERO_R35_REPLAY_MAX_BLOCKS (SC blocks),
// DERO_R35_REPLAY_SKIP_VERIFY=1 (no NODE-SHARE denominator).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/transaction"
)

const r35ReplayFloor = int64(7_498_540)

func r35CPUSeconds() float64 {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return 0
	}
	return float64(ru.Utime.Sec+ru.Stime.Sec) + float64(ru.Utime.Usec+ru.Stime.Usec)/1e6
}

// r35ReplayRefused names why a datadir must not be opened (empty: allowed).
func r35ReplayRefused(dir, confirm string) string {
	clean := filepath.Clean(dir)
	if real, err := filepath.EvalSymlinks(clean); err == nil { // r35 verifier: a symlink to a live store is that store
		clean = real
	}
	clean = strings.ToLower(clean)
	switch {
	case strings.Contains(clean, "dero-data"), strings.Contains(clean, filepath.Join("node2", "data")):
		return "refusing a datadir inside a live store: use an APFS clone"
	case confirm != dir:
		return "DERO_R35_REPLAY_CLONE_OK must name the same cloned datadir"
	}
	return ""
}

func TestR35RollingReplayGuard(t *testing.T) {
	live := filepath.Join(t.TempDir(), "dero-data")
	link := filepath.Join(t.TempDir(), "looks-like-a-clone")
	if err := os.Mkdir(live, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(live, link); err != nil {
		t.Fatal(err)
	}
	if r35ReplayRefused(link, link) == "" {
		t.Errorf("a symlink to a live store's path must be refused")
	}
	for _, c := range []struct {
		dir, ok string
		refused bool
	}{{"/x/dero-data", "/x/dero-data", true}, {"/x/DERO-DATA/mainnet", "/x/DERO-DATA/mainnet", true},
		{"/p/node2/data", "/p/node2/data", true}, {"/c/r35", "", true}, {"/c/r35", "/c/r36", true}, {"/c/r35", "/c/r35", false}} {
		if got := r35ReplayRefused(c.dir, c.ok) != ""; got != c.refused {
			t.Errorf("%s (confirm %q): refused %v, want %v", c.dir, c.ok, got, c.refused)
		}
	}
}

func TestR35RollingReplay(t *testing.T) {
	dir := os.Getenv("DERO_R35_REPLAY_DATADIR")
	if dir == "" {
		t.Skip("set DERO_R35_REPLAY_DATADIR (and DERO_R35_REPLAY_CLONE_OK) to a CLONED datadir")
	}
	if why := r35ReplayRefused(dir, os.Getenv("DERO_R35_REPLAY_CLONE_OK")); why != "" {
		t.Fatal(why)
	}
	outdir := os.Getenv("DERO_R35_REPLAY_OUT")
	from := int64(7_926_395)
	if v := os.Getenv("DERO_R35_REPLAY_FROM"); v != "" {
		from, _ = strconv.ParseInt(v, 10, 64)
	}
	if from < r35ReplayFloor {
		t.Fatalf("DERO_R35_REPLAY_FROM %d is below %d", from, r35ReplayFloor)
	}
	maxBlocks, _ := strconv.Atoi(os.Getenv("DERO_R35_REPLAY_MAX_BLOCKS"))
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
	sum := map[string]interface{}{"kind": "r35_rolling_replay", "test": "blockchain:TestR35RollingReplay", "from_parent_height": from, "top_topo": top}

	// ---- scan
	type blk struct {
		topo   int64
		txs    []*transaction.Transaction
		nsc    int
		minRef uint64
	}
	var all []blk
	var scBlocks []blk
	scanned, ntx, sctxs, skippedRef := 0, 0, 0, 0
	for topo := from + 1; topo <= top; topo++ {
		rec, err := chain.Store.Topo_store.Read(topo)
		if err != nil {
			t.Fatalf("topo %d: %v", topo, err)
		}
		bl, err := chain.Load_BL_FROM_ID(rec.BLOCK_ID)
		if err != nil && top-topo < 64 {
			// an APFS clone of a running node can hold topo records of the last few blocks whose block files were not
			// yet written when the clone was taken: the window ends at the last block the clone holds
			sum["clone_tip_truncated"] = map[string]interface{}{"top_topo_record": top, "first_missing_topo": topo, "error": err.Error()}
			top = topo - 1
			break
		}
		if err != nil {
			t.Fatalf("block at topo %d: %v", topo, err)
		}
		if int64(bl.Height) != topo {
			t.Fatalf("topo %d holds height %d: the replay assumes topo == height", topo, bl.Height)
		}
		scanned++
		b := blk{topo: topo, minRef: ^uint64(0)}
		for _, h := range bl.Tx_hashes {
			raw, err := chain.Store.Block_tx_store.ReadTX(h)
			if err != nil {
				t.Fatalf("tx %s: %v", h.String()[:12], err)
			}
			tx := &transaction.Transaction{}
			if err = tx.Deserialize(raw); err != nil {
				t.Fatalf("tx %s: %v", h.String()[:12], err)
			}
			b.txs = append(b.txs, tx)
			if tx.IsRegistration() { // a registration references no state
				continue
			}
			if tx.Height < uint64(r35ReplayFloor) {
				t.Fatalf("height %d: tx %s references state %d below the floor", topo, h.String()[:12], tx.Height)
			}
			if tx.TransactionType == transaction.SC_TX {
				b.nsc++
				if tx.Height < b.minRef { // the R34 replay's rule: the SC txs' reference state
					b.minRef = tx.Height
				}
			}
		}
		ntx += len(b.txs)
		all = append(all, b)
		if b.nsc > 0 {
			sctxs += b.nsc
			if b.minRef < uint64(from) {
				skippedRef++ // its reference state is below the window: the R34 replay's rule
				continue
			}
			scBlocks = append(scBlocks, b)
		}
	}
	sum["blocks_scanned"], sum["txs_in_window"], sum["sc_tx_found"], sum["sc_blocks"] = scanned, ntx, sctxs, len(scBlocks)+skippedRef
	sum["sc_blocks_skipped_ref_below_from"] = skippedRef
	sum["window_top"] = top
	if len(all) > 0 {
		sum["first_height"], sum["last_height"] = all[0].topo, all[len(all)-1].topo
	}
	t.Logf("scan: %d blocks (%d..%d), %d txs, %d SC txs in %d blocks, %.0f s", scanned, from+1, top, ntx, sctxs, len(scBlocks)+skippedRef, time.Since(t0).Seconds())
	if maxBlocks > 0 && maxBlocks < len(scBlocks) {
		scBlocks = scBlocks[:maxBlocks]
		sum["max_blocks"] = maxBlocks
	}

	// ---- NODE-SHARE denominator: proof verification of every tx in the window
	if os.Getenv("DERO_R35_REPLAY_SKIP_VERIFY") == "" {
		var verified, failed int64
		jobs := make(chan *transaction.Transaction, 64)
		var wg sync.WaitGroup
		c0, w0 := r35CPUSeconds(), time.Now()
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for tx := range jobs {
					if tx.IsRegistration() || tx.IsCoinbase() || tx.IsPremine() {
						continue
					}
					if err := chain.Verify_Transaction_NonCoinbase(tx); err != nil {
						atomic.AddInt64(&failed, 1)
					} else {
						atomic.AddInt64(&verified, 1)
					}
				}
			}()
		}
		for _, b := range all {
			for _, tx := range b.txs {
				jobs <- tx
			}
		}
		close(jobs)
		wg.Wait()
		sum["verify_txs"], sum["verify_failed"] = verified, failed
		sum["verify_cpu_seconds"], sum["verify_wall_seconds"] = r35CPUSeconds()-c0, time.Since(w0).Seconds()
		t.Logf("verified %d txs (%d failed): %.1f s CPU, %.1f s wall", verified, failed, r35CPUSeconds()-c0, time.Since(w0).Seconds())
		if failed > 0 {
			t.Errorf("%d txs of accepted blocks failed verification on the clone", failed)
		}
	}

	// ---- replay: legacy then R34, per block
	counts := map[string]int{}
	var mismatches, fidelity []string
	streamL, streamR := sha256.New(), sha256.New()
	scNanos := map[bool]int64{}
	for i, b := range scBlocks {
		var lo, ro r34BlockOut
		for _, legacy := range []bool{true, false} {
			r34ReplayLegacy = legacy
			before := atomic.LoadInt64(&r34ReplaySCNanos)
			o, err := r34ReplayBlock(chain, b.topo, sink, &buf, &mu)
			if err != nil {
				t.Fatalf("replay (legacy=%v) at %d: %v", legacy, b.topo, err)
			}
			scNanos[legacy] += atomic.LoadInt64(&r34ReplaySCNanos) - before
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
			ls, rs := r34TxSig(r34Canon(l)), r34TxSig(r34Canon(r))
			streamL.Write([]byte(ls + "\n"))
			streamR.Write([]byte(rs + "\n"))
			if r34TxSig(l) == r34TxSig(r) {
				counts["identical_raw"]++
			}
			if ls == rs {
				counts["identical"]++
			} else {
				counts["mismatched"]++
				mismatches = append(mismatches, fmt.Sprintf("h=%d tx=%s action=%s entry=%s legacy{gas=%d out=%s} r34{gas=%d out=%s}",
					r.Height, r.Txid, r.Action, r.Entrypoint, l.Gas, r34Short(l.Outcome), r.Gas, r34Short(r.Outcome)))
			}
			if strings.HasPrefix(r.Outcome, "revert") {
				counts["outcome_revert"]++
			} else if r.Outcome == "ok" {
				counts["outcome_ok"]++
			} else {
				counts["outcome_not_logged"]++
			}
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
				fidelity = append(fidelity, fmt.Sprintf("h=%d tree=%.15s replay!=stored", b.topo, k))
			}
		}
		if ok {
			counts["fidelity_blocks_match_stored"]++
		} else {
			counts["fidelity_blocks_differ_from_stored"]++
		}
		if (i+1)%200 == 0 {
			t.Logf("replayed %d/%d SC blocks (height %d), %d txs, %d mismatched", i+1, len(scBlocks), b.topo, counts["compared"], counts["mismatched"])
		}
	}
	if len(scBlocks) > 0 {
		sum["first_replayed_height"], sum["last_replayed_height"] = scBlocks[0].topo, scBlocks[len(scBlocks)-1].topo
	}
	sum["counts"], sum["mismatches"], sum["fidelity_failures"] = counts, mismatches, fidelity
	sum["legacy_stream_sha256"], sum["r34_stream_sha256"] = hex.EncodeToString(streamL.Sum(nil)), hex.EncodeToString(streamR.Sum(nil))
	dl, dr := float64(scNanos[true])/1e9, float64(scNanos[false])/1e9
	sum["dvm_seconds_legacy"], sum["dvm_seconds_r34"] = dl, dr
	if dr > 0 {
		sum["dvm_speedup_r34"] = dl / dr
	}
	if v, ok := sum["verify_cpu_seconds"].(float64); ok && v+dr > 0 {
		sum["node_share_upper_r34"] = dr / (v + dr)
		sum["node_share_upper_legacy"] = dl / (v + dl)
		sum["node_share_definition"] = "dvm_seconds / (verify_cpu_seconds + dvm_seconds); upper bound (nonce checks, non-SC execution, hashing, commit not in the denominator)"
	}
	sum["wall_seconds"] = time.Since(t0).Seconds()
	js, _ := json.MarshalIndent(sum, "", " ")
	t.Logf("%s", js)
	if outdir != "" {
		os.MkdirAll(outdir, 0700)
		os.WriteFile(filepath.Join(outdir, "r35_rolling_replay_summary.json"), js, 0600)
	}
	if len(scBlocks) > 0 && counts["compared"] == 0 {
		t.Errorf("SC blocks found but no SC tx compared")
	}
	if len(mismatches) > 0 {
		t.Errorf("%d legacy-vs-R34 mismatches, first: %s", len(mismatches), mismatches[0])
	}
	if len(fidelity) > 0 {
		t.Errorf("%d replay-vs-stored fidelity failures, first: %s", len(fidelity), fidelity[0])
	}
}
