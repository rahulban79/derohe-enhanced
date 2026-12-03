package p2p

// r36 B351: the grey count (entries of peer_map that are not whitelisted, in total and per netgroup) is a running
// counter maintained on every add, remove and grey->white transition under peer_mutex. r35 made it one census per
// gossiped list (grey_counts_locked scanned peer_map with a netgroup parse per entry); now reading it is O(1).
// The same rules apply (MAX_GREY_TOTAL, MAX_GREY_PER_NETGROUP); only how the count is kept changed. Local bookkeeping:
// nothing on the wire changes.
//
// Self-healing: a write to peer_map that bypasses the helpers (the peers.json load decodes straight into the map;
// tests build maps by hand) is caught by len(peer_map) != grey_tracked_len, a different map, or an explicit invalidation, and the next
// read recounts once (p2p_grey_recounts_total). An in-place Whitelist flip outside peer_set_white_locked would not be
// seen: Peer_SetSuccess, the only non-test writer of Whitelist, goes through it.

import (
	goreflect "reflect" // a test of this package declares a func named reflect

	"github.com/deroproject/derohe/metrics"
)

var grey_total int
var grey_groups = map[string]int{}
var grey_tracked_len = -1    // len(peer_map) when the counters were last exact; -1 = recount on the next read
var grey_tracked_map uintptr // ... and which map that was (a test or a load may replace peer_map wholesale)

var grey_recounts = metrics.Set.NewCounter("p2p_grey_recounts_total")

func grey_add_locked(p *Peer, d int) {
	if p == nil || p.Whitelist {
		return
	}
	grey_total += d
	if g := netgroup(p.Address); g != "" {
		if grey_groups[g] += d; grey_groups[g] <= 0 {
			delete(grey_groups, g)
		}
	}
}

// grey_census_locked is the full scan (the r35 grey_counts_locked); used to (re)build the counters and by the tests.
func grey_census_locked() (total int, groups map[string]int) {
	groups = map[string]int{}
	for _, v := range peer_map {
		if v.Whitelist {
			continue
		}
		total++
		if g := netgroup(v.Address); g != "" {
			groups[g]++
		}
	}
	return
}

func peer_map_id() uintptr { return goreflect.ValueOf(peer_map).Pointer() }

func grey_sync_locked() {
	if grey_tracked_len == len(peer_map) && grey_tracked_map == peer_map_id() {
		return
	}
	grey_total, grey_groups = grey_census_locked()
	grey_tracked_len, grey_tracked_map = len(peer_map), peer_map_id()
	grey_recounts.Inc()
}

// grey_invalidate_locked forces a recount (after a write that bypassed the helpers).
func grey_invalidate_locked() { grey_tracked_len = -1 }

func peer_map_put_locked(k string, p *Peer) {
	grey_sync_locked()
	if old, ok := peer_map[k]; ok {
		grey_add_locked(old, -1)
	}
	peer_map[k] = p
	grey_add_locked(p, +1)
	grey_tracked_len = len(peer_map)
}

func peer_map_del_locked(k string) {
	grey_sync_locked()
	if old, ok := peer_map[k]; ok {
		grey_add_locked(old, -1)
		delete(peer_map, k)
	}
	grey_tracked_len = len(peer_map)
}

// peer_set_white_locked marks p whitelisted; a grey entry of the table leaves the grey count.
func peer_set_white_locked(p *Peer) {
	grey_sync_locked()
	if !p.Whitelist && peer_map[ParseIPNoError(p.Address)] == p {
		grey_add_locked(p, -1)
	}
	p.Whitelist = true
}

// grey_counts_locked is the grey count, O(1) (caller holds peer_mutex). The map is the live counter: read only.
func grey_counts_locked() (total int, groups map[string]int) {
	grey_sync_locked()
	return grey_total, grey_groups
}
