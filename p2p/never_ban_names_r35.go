package p2p

// Round 35 (B352, P2P-07; B353, P2P-14): the never-ban list is built once, before any p2p goroutine starts, and its
// hostnames are resolved outside every lock.
//
// nonbanlist: seeds were appended in P2P_Init but exclusive and priority nodes in P2P_engine, which runs concurrently
// with P2P_Server_v2's accept loop (a -race data race on the slice header, and a priority node not yet exempt in the
// first moments). build_nonbanlist now collects all three in P2P_Init before `go P2P_Server_v2()`; the slice is
// read-only afterwards (tests replace it only while no p2p goroutine runs).
//
// Hostnames (the testnet seed is one; priority and exclusive nodes may be): refresh_never_ban_names resolves them with
// a deadline per name, off-lock, once in P2P_Init and then every NEVER_BAN_REFRESH (NEVER_BAN_RETRY after a failure).
// A failed lookup is never stored: the name keeps its last good answer, or none, and is retried.

import "context"
import "net"
import "strings"
import "sync/atomic"
import "time"

import "github.com/deroproject/derohe/config"
import "github.com/deroproject/derohe/globals"
import "github.com/deroproject/derohe/metrics"

const NEVER_BAN_REFRESH = 10 * time.Minute
const NEVER_BAN_RETRY = 30 * time.Second
const NEVER_BAN_LOOKUP_TIMEOUT = 3 * time.Second

// never_ban_names holds a map[string][]string: hostname -> its IPs (successful lookups only); Load returns nil until
// the first refresh (go1.17 module: atomic.Value, not atomic.Pointer[T]).
var never_ban_names never_ban_name_map

type never_ban_name_map struct{ v atomic.Value }

func (m *never_ban_name_map) Load() map[string][]string {
	if x, ok := m.v.Load().(map[string][]string); ok {
		return x
	}
	return nil
}

func (m *never_ban_name_map) Store(x map[string][]string) { m.v.Store(x) }

// never_ban_lookup is the resolver (a variable so tests can stub it).
var never_ban_lookup = func(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

var never_ban_lookup_failures = metrics.Set.NewCounter("p2p_never_ban_lookup_failures_total")

// build_nonbanlist is the full never-ban list: the network's seeds, then every exclusive and priority node as typed.
func build_nonbanlist(mainnet bool, args map[string]interface{}) (list []string) {
	seeds := config.Testnet_seed_nodes
	if mainnet {
		seeds = config.Mainnet_seed_nodes
	}
	for i := range seeds {
		list = append(list, strings.ToLower(seeds[i]))
	}
	for _, flag := range []string{"--add-exclusive-node", "--add-priority-node"} {
		if v, ok := args[flag]; ok && v != nil {
			if l, ok := v.([]string); ok {
				list = append(list, l...)
			}
		}
	}
	return
}

// never_ban_hostnames lists the distinct non-IP hosts of nonbanlist.
func never_ban_hostnames() (names []string) {
	seen := map[string]bool{}
	for _, e := range nonbanlist {
		host, _, err := net.SplitHostPort(e)
		if err != nil {
			host = e
		}
		if host == "" || net.ParseIP(host) != nil || seen[host] {
			continue
		}
		seen[host] = true
		names = append(names, host)
	}
	return
}

// refresh_never_ban_names resolves every hostname of nonbanlist (never under a lock) and publishes the result; a name
// whose lookup fails keeps its previous good answer. Returns the count of names that failed this time.
func refresh_never_ban_names(timeout time.Duration) (failed int) {
	names := never_ban_hostnames()
	if len(names) == 0 {
		return 0
	}
	old := never_ban_names.Load()
	next := map[string][]string{}
	for _, n := range names {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		addrs, err := never_ban_lookup(ctx, n)
		cancel()
		if err != nil || len(addrs) == 0 {
			failed++
			never_ban_lookup_failures.Inc()
			if prev, ok := old[n]; ok {
				next[n] = prev
			}
			continue
		}
		next[n] = append([]string(nil), addrs...)
	}
	never_ban_names.Store(next)
	return
}

// never_ban_refresher re-resolves the names until the p2p layer exits (started by P2P_Init only when there are names).
func never_ban_refresher() {
	defer globals.Recover(3)
	wait := NEVER_BAN_REFRESH
	if p := never_ban_names.Load(); len(p) < len(never_ban_hostnames()) {
		wait = NEVER_BAN_RETRY
	}
	for {
		select {
		case <-Exit_Event:
			return
		case <-time.After(wait):
		}
		wait = NEVER_BAN_REFRESH
		if refresh_never_ban_names(NEVER_BAN_LOOKUP_TIMEOUT) > 0 {
			wait = NEVER_BAN_RETRY
		}
	}
}
