package p2p

// r36 B351: the per-connection INV chunk-ID budget and the running grey counter.

import (
	"fmt"
	"math/rand"
	"net"
	"testing"
	"time"

	"github.com/go-logr/logr"
)

func r36_chunk_ids(n int, blid [32]byte) (l [][32 + 1 + 32]byte) {
	for i := 0; i < n; i++ {
		var id [32 + 1 + 32]byte
		copy(id[:], blid[:])
		id[32] = byte(i)
		l = append(l, id)
	}
	return
}

func TestR36InvChunkBudget(t *testing.T) {
	c := &Connection{}
	t0 := time.Unix(1_700_000_000, 0)
	ids := r36_chunk_ids(MAX_INV_CHUNKS, [32]byte{1})
	th0 := inv_chunk_throttled.Get()
	for i := 0; i < INV_CHUNK_BURST/MAX_INV_CHUNKS; i++ { // the burst passes whole
		if got := len(c.clip_inv_chunks(ids, t0)); got != MAX_INV_CHUNKS {
			t.Fatalf("burst message %d clipped to %d", i, got)
		}
	}
	if got := len(c.clip_inv_chunks(ids, t0)); got != 0 {
		t.Fatalf("over the burst: %d passed", got)
	}
	if got := len(c.clip_inv_chunks(ids, t0.Add(time.Second))); got != INV_CHUNK_RATE {
		t.Fatalf("after 1 s: %d passed, want %d", got, INV_CHUNK_RATE)
	}
	if d := inv_chunk_throttled.Get() - th0; d != uint64(MAX_INV_CHUNKS+MAX_INV_CHUNKS-INV_CHUNK_RATE) {
		t.Fatalf("p2p_inv_chunk_throttled_total moved %d", d)
	}
	// honest relay: 64 chunk IDs per 18 s block from one peer (2x the 32 chunks a block is split into), 1,000 blocks
	h := &Connection{}
	for b := 0; b < 1000; b++ {
		at := t0.Add(time.Duration(b) * 18 * time.Second)
		for m := 0; m < 64; m++ {
			if len(h.clip_inv_chunks(r36_chunk_ids(1, [32]byte{byte(b)}), at)) != 1 {
				t.Fatalf("honest relay clipped at block %d", b)
			}
		}
	}
	// the txid budget keeps its own constants
	if got := (&inv_budget{}).take(INV_TX_BURST+5, t0); got != INV_TX_BURST {
		t.Fatalf("txid bucket burst %d", got)
	}
}

// a mocked connection that announces chunk IDs above the budget: NotifyINV processes only the budgeted ones
func TestR36NotifyINVChunksThrottled(t *testing.T) {
	r25_reset(t)
	ch := r26_sim_chain(t, 2)
	top := ch.Get_Top_ID() // a block this node has: the announced chunks are not fetched, so no GetObject is sent
	c := &Connection{Peer_ID: 0x3610, logger: logr.Discard(), Addr: &net.UDPAddr{IP: net.ParseIP("192.0.2.61"), Port: 11011}}
	ids := r36_chunk_ids(MAX_INV_CHUNKS, top)
	th0 := inv_chunk_throttled.Get()
	for i := 0; i < INV_CHUNK_BURST/MAX_INV_CHUNKS+2; i++ {
		if err := c.NotifyINV(ObjectList{Chunk_list: ids}, &Dummy{}); err != nil {
			t.Fatalf("INV %d: %v", i, err)
		}
	}
	if d := inv_chunk_throttled.Get() - th0; d < uint64(MAX_INV_CHUNKS) {
		t.Fatalf("NotifyINV above budget throttled only %d chunk IDs", d)
	}
	if c.exited.Load() != 0 {
		t.Fatal("throttling disconnected the peer (it must only ignore)")
	}
}

func r36_peer_map_swap(t testing.TB) {
	peer_mutex.Lock()
	saved := peer_map
	peer_map = map[string]*Peer{}
	peer_mutex.Unlock()
	t.Cleanup(func() { peer_mutex.Lock(); peer_map = saved; peer_mutex.Unlock() })
}

func r36_grey_matches(t *testing.T, step string) {
	t.Helper()
	peer_mutex.Lock()
	defer peer_mutex.Unlock()
	r0 := grey_recounts.Get()
	total, groups := grey_counts_locked()
	if grey_recounts.Get() != r0 {
		t.Fatalf("%s: the read recounted (the running counter was not kept)", step)
	}
	ct, cg := grey_census_locked()
	if total != ct || len(groups) != len(cg) {
		t.Fatalf("%s: running grey %d / %d groups, census %d / %d groups", step, total, len(groups), ct, len(cg))
	}
	for g, n := range cg {
		if groups[g] != n {
			t.Fatalf("%s: netgroup %s running %d census %d", step, g, groups[g], n)
		}
	}
}

func TestR36GreyCounterRunning(t *testing.T) {
	r36_peer_map_swap(t)
	rnd := rand.New(rand.NewSource(36))
	var addrs []string
	for i := 0; i < 400; i++ {
		pre := []string{"192.0.2.", "198.51.100.", "203.0.113."}[rnd.Intn(3)] // documentation ranges, 3 netgroups
		addrs = append(addrs, fmt.Sprintf("%s%d:%d", pre, 1+rnd.Intn(240), 11011+rnd.Intn(4)))
	}
	peer_add_gossip_batch(addrs[:31], "")
	r36_grey_matches(t, "first batch")
	for i := 31; i+31 <= len(addrs); i += 31 {
		peer_add_gossip_batch(addrs[i:i+31], "")
		r36_grey_matches(t, fmt.Sprintf("batch at %d", i))
	}
	for i := 0; i < 40; i++ { // grey -> white
		Peer_SetSuccess(addrs[rnd.Intn(len(addrs))])
	}
	r36_grey_matches(t, "whitelisted")
	for i := 0; i < 40; i++ {
		if p := GetPeerInList(addrs[rnd.Intn(len(addrs))]); p != nil {
			Peer_Delete(p)
		}
	}
	r36_grey_matches(t, "deleted")
	peer_mutex.Lock()
	n := 0
	for _, v := range peer_map { // fail some grey ones out; clean_up purges them (and may delete one twice)
		if !v.Whitelist && n < 30 {
			v.FailCount = 8
			n++
		}
	}
	peer_mutex.Unlock()
	clean_up()
	r36_grey_matches(t, "purged")
	Peer_Add(&Peer{Address: "203.0.113.250:11011", LastConnected: uint64(time.Now().Unix())})
	Peer_Add(&Peer{Address: "203.0.113.251:11011", LastConnected: uint64(time.Now().Unix()), Whitelist: true})
	r36_grey_matches(t, "Peer_Add")
	// a write that bypasses the helpers is healed by one recount
	peer_mutex.Lock()
	peer_map["198.51.100.252:11011"] = &Peer{Address: "198.51.100.252:11011", LastConnected: 1}
	r0 := grey_recounts.Get()
	total, _ := grey_counts_locked()
	ct, _ := grey_census_locked()
	healed := grey_recounts.Get() == r0+1 && total == ct
	peer_mutex.Unlock()
	if !healed {
		t.Fatal("a direct map write was not healed by a recount")
	}
}

// O(1) against the table size: the read cost is flat from 64 to MAX_GREY_TOTAL entries.
func BenchmarkR36PeerListGrey(b *testing.B) {
	for _, size := range []int{64, 256, MAX_GREY_TOTAL} {
		b.Run(fmt.Sprintf("table%d", size), func(b *testing.B) {
			r36_peer_map_swap(b)
			peer_mutex.Lock()
			now := uint64(time.Now().Unix())
			for i := 0; i < size; i++ {
				key := fmt.Sprintf("192.0.2.%d:%d", i%256, 20000+i/256)
				peer_map_put_locked(key, &Peer{Address: key, LastConnected: now})
			}
			peer_mutex.Unlock()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				peer_mutex.Lock()
				grey_admissible_locked("198.51.100.9:11011")
				peer_mutex.Unlock()
			}
		})
	}
}
