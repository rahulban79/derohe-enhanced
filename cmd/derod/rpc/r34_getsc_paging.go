package rpc

// r34 DVM-I9 (dero-game-theory-rft R34, rpc-wallet workstream): opt-in filter and paging for DERO.GetSC
// variables:true. Measured 2026-11-18 (read-only, r34 dvm-integration / infra-go): a full dump of gt_pool is 63.7 KB
// with 478 string keys and grows per proven height; the name service is 1.8 MB with 22,688 keys; the audits dump
// everything on every run to read a few key families. The params live here, not in the consensus-guarded rpc/
// package. Without keysprefix, limit and cursor the answer is byte-for-byte what it was (TestR34GetSCPagingDefault).
// Non-consensus: a read of committed state only.

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/metrics"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/graviton"
)

// GETSC_MAX_PAGE bounds "limit" (entries per page).
const GETSC_MAX_PAGE = 10000

// GetSC_Paged_Params is DERO.GetSC's request: the rpc package's params plus
//   - keysprefix: with variables:true, only string-keyed variables whose key starts with it (uint64 keys and the
//     balances map are then left out);
//   - limit: with variables:true, at most this many entries (string keys, uint64 keys and balances together) per
//     answer; when more exist the answer carries "nextcursor";
//   - cursor: a "nextcursor" from an earlier answer; the listing resumes after its key at the SAME topoheight.
type GetSC_Paged_Params struct {
	rpc.GetSC_Params
	KeysPrefix string `json:"keysprefix,omitempty"`
	Limit      int    `json:"limit,omitempty"`
	Cursor     string `json:"cursor,omitempty"`
}

type getsc_page struct {
	prefix      string
	has_prefix  bool
	limit       int
	after       []byte // resume strictly after this raw key
	cursor_topo int64
	last        []byte // last raw key given in this answer
	cache_tag   string // r35 RPC35-07: names the tree (scid + state version) for the cursor cache; "" = no cache
	scanned     int    // r35 RPC35-07: entries this answer iterated without answering them (skipped or filtered)
	resumed     bool   // r35 RPC35-07: the listing resumed from a cached cursor (no re-scan)
}

// page validates the r34 options. Pure.
func (pp GetSC_Paged_Params) page() (g getsc_page, err error) {
	g.prefix, g.has_prefix, g.limit = pp.KeysPrefix, pp.KeysPrefix != "", pp.Limit
	if !pp.Variables && (g.has_prefix || pp.Limit != 0 || pp.Cursor != "") {
		return g, refuse_input("GetSC", "paging", "keysprefix, limit and cursor apply to variables:true only")
	}
	if pp.Limit < 0 || pp.Limit > GETSC_MAX_PAGE {
		return g, refuse_input("GetSC", "paging", fmt.Sprintf("limit %d outside 0..%d", pp.Limit, GETSC_MAX_PAGE))
	}
	if pp.Cursor != "" {
		i := strings.IndexByte(pp.Cursor, ':')
		if i <= 0 {
			return g, refuse_input("GetSC", "cursor", "want topoheight:hexkey as answered in nextcursor")
		}
		if g.cursor_topo, err = strconv.ParseInt(pp.Cursor[:i], 10, 64); err != nil || g.cursor_topo < 1 {
			return g, refuse_input("GetSC", "cursor", "bad topoheight")
		}
		if g.after, err = hex.DecodeString(pp.Cursor[i+1:]); err != nil || len(g.after) == 0 {
			return g, refuse_input("GetSC", "cursor", "bad key")
		}
	}
	return g, nil
}

func (g *getsc_page) next_cursor(topoheight int64) string {
	return fmt.Sprintf("%d:%x", topoheight, g.last)
}

// keep reports whether the raw tree entry (k, v) is one the variables listing gives, under the prefix filter. It
// mirrors the listing's own tests in GetSC (balances: 32-byte key and 8-byte value; variables: a key and value that
// unmarshal), so a page counts only entries that are answered.
func (g *getsc_page) keep(k, v []byte) bool {
	if len(k) == 0 {
		return false
	}
	if len(k) == 32 && len(v) == 8 {
		return !g.has_prefix
	}
	if !(k[len(k)-1] >= 0x3 && k[len(k)-1] < 0x80) {
		return false
	}
	var vark, varv dvm.Variable
	if vark.UnmarshalBinary(k) != nil || varv.UnmarshalBinary(v) != nil {
		return false
	}
	if !g.has_prefix {
		return true
	}
	return vark.Type == dvm.String && strings.HasPrefix(vark.ValueString, g.prefix)
}

// state_read_error (r34 INF-G6): a store read that failed is answered as an error instead of status "OK" with an
// empty or partial result. r34c GT-B55: each one is counted in rpc_state_read_failed_total{method} (method is a
// literal of the call site, so the series are bounded; registered in metrics/metric_registry.json).
func state_read_error(method, what string, topoheight int64, err error) error {
	metrics.Set.GetOrCreateCounter(fmt.Sprintf(`rpc_state_read_failed_total{method=%q}`, method)).Inc()
	return fmt.Errorf("state read failed (%s) at topoheight %d: %v", what, topoheight, err)
}

// getsc_list_variables is GetSC's variables:true listing (upstream code, moved here unchanged apart from the r34
// marks): it fills result's balances, string keys and uint64 keys from tree, under page's prefix and limit, and
// answers the next cursor when a page is full. r34 INF-G6: a store fault mid-scan is an error, not a partial OK.
func getsc_list_variables(sc_data_tree *graviton.Tree, page *getsc_page, result *rpc.GetSC_Result, topoheight int64) (next string, err error) {
	c := sc_data_tree.Cursor()
	cursor := &c
	var k, v []byte
	emitted, skipping := 0, page.after != nil
	// r35 RPC35-07: graviton cursors cannot seek, so a resume re-scanned the tree from First() up to the cursor's key
	// (O(N) per page). The cursor a full page stopped at is kept (r35_getsc_cursor.go) and a resume of exactly that
	// listing continues from it; any other resume (evicted, expired, another node) scans as before.
	resumed := false
	if skipping && page.cache_tag != "" {
		if e := getsc_cursor_take(getsc_cursor_key(page, page.after)); e != nil {
			cursor, k, v, skipping, resumed = e.cur, e.k, e.v, false, true
			page.resumed = true
		}
	}
	if !resumed {
		k, v, err = cursor.First()
	}
	for ; err == nil; k, v, err = cursor.Next() {
		var vark, varv dvm.Variable
		if skipping { // r34 DVM-I9: resume strictly after the cursor's key (graviton order is fixed per snapshot)
			page.scanned++
			if string(k) == string(page.after) {
				skipping = false
			}
			continue
		}
		if !page.keep(k, v) {
			page.scanned++
			continue
		}
		if page.limit > 0 && emitted >= page.limit { // a page is full and one more entry exists
			if page.cache_tag != "" {
				getsc_cursor_put(getsc_cursor_key(page, page.last), cursor, k, v)
			}
			return page.next_cursor(topoheight), nil
		}
		page.last = append(page.last[:0], k...)
		emitted++

		_ = vark
		_ = varv
		_ = k
		_ = v

		//fmt.Printf("key '%x'  value '%x'\n", k, v)
		if len(k) == 32 && len(v) == 8 { // it's SC balance
			result.Balances[fmt.Sprintf("%x", k)] = binary.BigEndian.Uint64(v)
		} else if k[len(k)-1] >= 0x3 && k[len(k)-1] < 0x80 && nil == vark.UnmarshalBinary(k) && nil == varv.UnmarshalBinary(v) {
			switch vark.Type {
			case dvm.Uint64:
				if varv.Type == dvm.Uint64 {
					result.VariableUint64Keys[vark.ValueUint64] = varv.ValueUint64
				} else {
					result.VariableUint64Keys[vark.ValueUint64] = fmt.Sprintf("%x", []byte(varv.ValueString))
				}

			case dvm.String:
				if varv.Type == dvm.Uint64 {
					result.VariableStringKeys[vark.ValueString] = varv.ValueUint64
				} else {
					result.VariableStringKeys[vark.ValueString] = fmt.Sprintf("%x", []byte(varv.ValueString))
				}
			default:
				err = fmt.Errorf("UNKNOWN Data type")
				return
			}

		}
	}
	if err != nil && err != graviton.ErrNoMoreKeys { // r34 INF-G6: a store fault mid-scan answered OK with a partial dump
		return "", state_read_error("GetSC", "sc variables", topoheight, err)
	}
	if skipping { // the cursor's key is not in this tree at this topoheight
		return "", refuse_input("GetSC", "cursor", "cursor key not found at its topoheight")
	}
	return "", nil
}
