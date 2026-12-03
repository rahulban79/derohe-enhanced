package walletapi

// r37 D8 (pre-HF3 forensics, hypothesis H4): would the wallet keep two history entries for one TXID carried by two
// blocks? Offline and NON-consensus: no daemon, no RPC, no chain. It drives the real code paths that decide it:
//
//   - the entry literal of synchistory_block (daemon_communication.go:977) keys an entry by the block it was found in
//     (TopoHeight: topo, BlockHash, TransactionPos, Pos) and only carries the TXID;
//   - InsertReplace (wallet.go:120-145) replaces an entry only when (TopoHeight, TransactionPos, Pos) is equal
//     (wallet.go:133), so it never merges by TXID;
//   - which blocks synchistory_block is called for at all: the bisection over the wallet's own encrypted balance
//     (daemon_communication.go:740-805), whose leaf set discover_leaves (sync_prefetch.go:76) reproduces exactly
//     (TestDiscoverLeavesMatchesSerial);
//   - synchistory_block skips side blocks (daemon_communication.go:871, !SideBlock) but has no check that the tx was
//     executed in that block: it never consults GetTransaction's valid_block / invalid_block (rpc/daemon_rpc.go:219-220).
//     The pin key "no_valid_block_check" names exactly that missing executed-in-this-block check.
//
// It prints one line "R37DUP {json}" that harness/forensics/prehf3/hypotheses.py d8 turns into the D8 record. This is
// a code-behaviour pre-flight, never a mainnet result: whether an exchange credits by TXID or by entry is not
// decidable from it (H4 stays NOT-DECIDABLE for the exchange).
//
//	go test ./walletapi -run TestR37DupEntry -count=1 -v

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// r37Entry builds an entry exactly as daemon_communication.go:977 does for block `topo` (fields not set there stay 0).
func r37Entry(height uint64, topo int64, blockhash, txid string, txpos, pos int, amount uint64) rpc.Entry {
	e := rpc.Entry{Height: height, Pos: pos, TopoHeight: topo, BlockHash: blockhash, TransactionPos: txpos, TXID: txid,
		Time: time.UnixMilli(1_600_000_000_000 + topo*18_000), Fees: 0}
	e.Amount, e.Incoming = amount, true // the receive branch (changed_balance > previous_balance)
	return e
}

func r37Count(es []rpc.Entry, txid string) (n int) {
	for _, e := range es {
		if e.TXID == txid {
			n++
		}
	}
	return
}

// r37Leaves: the blocks synchistory_block is called for, when the wallet's encrypted balance changes at `changes`.
func r37Leaves(start, end int64, changes map[int64]bool) map[int64]bool {
	bal := map[int64][]byte{}
	v := 0
	for t := start; t <= end; t++ {
		if changes[t] {
			v++
		}
		bal[t] = []byte(fmt.Sprint(v))
	}
	got := discover_leaves(start, bal[start], end, bal[end], -1, 1, func(t int64) ([]byte, bool) { return bal[t], true })
	out := map[int64]bool{}
	for _, t := range got {
		out[t] = true
	}
	return out
}

type r37Result struct {
	Schema          string            `json:"schema"`
	StorageSameTXID int               `json:"storage_entries_same_txid_two_blocks"`
	ShowTransfersIn int               `json:"show_transfers_in_same_txid"`
	PaymentsTXID    int               `json:"get_payments_txid_entries"`
	RescanSameBlock int               `json:"rescan_same_block_entries"`
	VisitTwice      map[string]int    `json:"visited_exec_twice"`
	VisitOnce       map[string]int    `json:"visited_exec_once"`
	Distances       []int             `json:"distances"`
	Pins            map[string]bool   `json:"pins"`
	VerdictByCase   map[string]string `json:"verdict_by_case"`
}

func r37Pins(t *testing.T) map[string]bool {
	src, err := os.ReadFile("daemon_communication.go")
	if err != nil {
		t.Fatalf("read daemon_communication.go: %v", err)
	}
	wsrc, err := os.ReadFile("wallet.go")
	if err != nil {
		t.Fatalf("read wallet.go: %v", err)
	}
	lines := strings.Split(string(src), "\n")
	wl := strings.Split(string(wsrc), "\n")
	// r36 B418: the literal is resolved by content (hypotheses.py WALLET_NEEDLES['entry']), not at a fixed line: the
	// B418 fix moved it from :977; the key keeps its name (the D8 record reads it)
	lit, nlit := false, 0
	for _, l := range lines {
		if strings.Contains(l, "entry := rpc.Entry{Height: bl.Height, Pos: t,") {
			nlit++
			lit = strings.Contains(l, "TopoHeight: topo") && strings.Contains(l, "TXID: tx.GetHash().String()")
		}
	}
	lit = lit && nlit == 1
	key := len(wl) >= 133 && strings.Contains(wl[132], "entries[i].TopoHeight == e.TopoHeight && entries[i].TransactionPos == e.TransactionPos && entries[i].Pos == e.Pos")
	// no non-test walletapi file reads the daemon's valid_block / invalid_block fields (the executed-in-this-block
	// check; side blocks are already skipped at daemon_communication.go:871)
	files, _ := filepath.Glob("*.go")
	rx := regexp.MustCompile(`\.(ValidBlock|InvalidBlock)\b`)
	noValid := true
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		if rx.Match(b) {
			noValid = false
		}
	}
	return map[string]bool{"entry_literal_keyed_by_block_977": lit, "insertreplace_key_tpos_133": key, "no_valid_block_check": noValid}
}

func TestR37DupEntry(t *testing.T) {
	var zero crypto.Hash
	txid := strings.Repeat("ab", 32) // inert marker, not a chain TXID
	res := r37Result{Schema: "r37 D8 walletdup v1", VisitTwice: map[string]int{}, VisitOnce: map[string]int{},
		VerdictByCase: map[string]string{}}

	// 1) storage: one TXID found in two blocks (topo 100 and 105) -> InsertReplace keeps both
	w := &Wallet_Memory{account: &Account{}}
	w.InsertReplace(zero, r37Entry(100, 100, "blk-a", txid, 0, 0, 7))
	w.InsertReplace(zero, r37Entry(105, 105, "blk-b", txid, 0, 0, 7))
	res.StorageSameTXID = r37Count(w.account.EntriesNative[zero], txid)
	res.ShowTransfersIn = r37Count(w.Show_Transfers(zero, false, true, false, 0, 0, "", "", 0, 0), txid)
	_, pe := w.Get_Payments_TXID(zero, txid)
	if pe.TXID == txid {
		res.PaymentsTXID = 1 // the TXID lookup returns the first match only (wallet.go:387)
	}

	// control: the same block processed again (a rescan) replaces, never duplicates
	w2 := &Wallet_Memory{account: &Account{}}
	w2.InsertReplace(zero, r37Entry(100, 100, "blk-a", txid, 0, 0, 7))
	w2.InsertReplace(zero, r37Entry(100, 100, "blk-a", txid, 0, 0, 7))
	res.RescanSameBlock = r37Count(w2.account.EntriesNative[zero], txid)

	// 2) visitation: carriers t1 and t2 = t1 + d, d = 1..10 (TX_VALIDITY_HEIGHT window), several bisection alignments
	for d := 1; d <= 10; d++ {
		res.Distances = append(res.Distances, d)
		for _, t1 := range []int64{37, 64, 100, 127, 128, 200} {
			t2 := t1 + int64(d)
			both := r37Leaves(0, 400, map[int64]bool{t1: true, t2: true})
			once := r37Leaves(0, 400, map[int64]bool{t1: true})
			if both[t1] && both[t2] {
				res.VisitTwice[fmt.Sprint(d)]++
			}
			if once[t2] {
				res.VisitOnce[fmt.Sprint(d)]++
			}
		}
	}
	res.Pins = r37Pins(t)

	twice, once := 0, 0
	for _, n := range res.VisitTwice {
		twice += n
	}
	for _, n := range res.VisitOnce {
		once += n
	}
	// the decision, from the measured facts above
	if res.StorageSameTXID == 2 && twice == 60 && res.Pins["no_valid_block_check"] {
		res.VerdictByCase["second_carrier_changes_wallet_balance"] = "double_entry"
	} else {
		res.VerdictByCase["second_carrier_changes_wallet_balance"] = "single_entry"
	}
	if once == 0 {
		res.VerdictByCase["second_carrier_leaves_wallet_balance_unchanged"] = "single_entry"
	} else {
		res.VerdictByCase["second_carrier_leaves_wallet_balance_unchanged"] = "double_entry"
	}
	b, _ := json.Marshal(res)
	fmt.Printf("R37DUP %s\n", b)

	// behaviour pins: a change in any of these is a changed H4 code fact and must be re-derived
	for k, v := range res.Pins {
		if !v {
			t.Errorf("source pin %s no longer holds: re-read the anchors and re-derive D8", k)
		}
	}
	if res.StorageSameTXID != 2 || res.ShowTransfersIn != 2 || res.RescanSameBlock != 1 || res.PaymentsTXID != 1 {
		t.Errorf("storage behaviour changed: %+v", res)
	}
	if twice != 60 || once != 0 {
		t.Errorf("visitation changed: twice %d (want 60) once %d (want 0)", twice, once)
	}
}
