package rpc

// r35 RPC35-07 (dero-rft B357): GetSC paging without an O(N) re-scan per page, and the scan that remains is paid.
//
// graviton's Cursor has First/Last/Next/Prev and no seek (vendor/github.com/deroproject/graviton/cursor.go), so a
// "cursor" resume skipped from First() to the cursor's key: paging the 22,688-key name service at limit 100 iterated
// ~2.6M entries over 227 pages, and a cursor near the end of a big tree cost a full scan for a tiny answer at the flat
// 2 tokens. Now:
//   - a full page leaves its live cursor here, keyed by the tree (scid + state version), the prefix filter and the
//     last key answered; the next page of exactly that listing continues from it (taken out, so one caller at a time
//     owns it). At most GETSC_CURSOR_CACHE cursors for at most GETSC_CURSOR_TTL; a miss scans as before, so answers are
//     identical either way (TestR35GetSCCursorCacheSameAnswer);
//   - entries a page iterated without answering them (skipped up to the cursor, or left out by keysprefix) are
//     debited to a remote or foreign caller at GETSC_SCAN_ENTRIES_PER_TOKEN (charge_caller_debt, r35_rpc_cost.go).
// Non-consensus: a read of committed state only.

import (
	"encoding/hex"
	"sync"
	"time"

	"github.com/deroproject/graviton"

	dmetrics "github.com/deroproject/derohe/metrics"
)

const (
	GETSC_CURSOR_CACHE           = 8
	GETSC_CURSOR_TTL             = time.Minute
	GETSC_SCAN_ENTRIES_PER_TOKEN = 64
)

var (
	getsc_cursor_hits   = dmetrics.Set.GetOrCreateCounter(`rpc_getsc_cursor_cache_hits_total`)
	getsc_cursor_misses = dmetrics.Set.GetOrCreateCounter(`rpc_getsc_cursor_cache_misses_total`)
	getsc_scan_tokens   = dmetrics.Set.GetOrCreateCounter(`rpc_getsc_scan_tokens_total`)
)

type getsc_cursor_entry struct {
	cur  *graviton.Cursor
	k, v []byte // the entry the cursor stands on: kept by the filter, not answered yet
	at   time.Time
}

var getsc_cursors = struct {
	sync.Mutex
	m map[string]*getsc_cursor_entry
}{m: map[string]*getsc_cursor_entry{}}

// getsc_cursor_key names one listing position: the tree, the prefix filter and the last key answered.
func getsc_cursor_key(page *getsc_page, after []byte) string {
	f := "-"
	if page.has_prefix {
		f = "+" + hex.EncodeToString([]byte(page.prefix))
	}
	return page.cache_tag + "|" + f + "|" + hex.EncodeToString(after)
}

// getsc_cursor_take removes and answers the live cursor stored under key (nil: none or expired).
func getsc_cursor_take(key string) *getsc_cursor_entry {
	getsc_cursors.Lock()
	defer getsc_cursors.Unlock()
	e := getsc_cursors.m[key]
	delete(getsc_cursors.m, key)
	if e == nil || time.Since(e.at) > GETSC_CURSOR_TTL {
		getsc_cursor_misses.Inc()
		return nil
	}
	getsc_cursor_hits.Inc()
	return e
}

// getsc_cursor_put stores cur (standing on k, v, which are copied) under key, evicting expired entries and then the
// oldest one when the cache is full.
func getsc_cursor_put(key string, cur *graviton.Cursor, k, v []byte) {
	e := &getsc_cursor_entry{cur: cur, k: append([]byte(nil), k...), v: append([]byte(nil), v...), at: time.Now()}
	getsc_cursors.Lock()
	defer getsc_cursors.Unlock()
	for kk, old := range getsc_cursors.m {
		if time.Since(old.at) > GETSC_CURSOR_TTL {
			delete(getsc_cursors.m, kk)
		}
	}
	for len(getsc_cursors.m) >= GETSC_CURSOR_CACHE {
		oldest, at := "", time.Time{}
		for kk, old := range getsc_cursors.m {
			if oldest == "" || old.at.Before(at) {
				oldest, at = kk, old.at
			}
		}
		delete(getsc_cursors.m, oldest)
	}
	getsc_cursors.m[key] = e
}

// getsc_scan_cost: tokens for n entries iterated and not answered (0 for none).
func getsc_scan_cost(n int) int {
	if n <= 0 {
		return 0
	}
	return (n + GETSC_SCAN_ENTRIES_PER_TOKEN - 1) / GETSC_SCAN_ENTRIES_PER_TOKEN
}
