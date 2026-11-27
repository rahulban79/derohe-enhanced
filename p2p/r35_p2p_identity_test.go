package p2p

// Round 35 (B350-B354, GT-B159, R35-P8): peer identity, per-input budgets, ban truth table, chunk races.
// Offline: net.Pipe peers, synthetic documentation addresses, no listener and no chain unless a simulator chain is
// started in a temp dir (r26_sim_chain).

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cenkalti/rpc2"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/globals"
)

func r35_score(ip string) float64 {
	penalty_mu.Lock()
	defer penalty_mu.Unlock()
	if m := penalty_map[ip]; m != nil {
		return m.score
	}
	return 0
}

func r35_reset_penalties(t *testing.T) {
	penalty_mu.Lock()
	saved := penalty_map
	penalty_map = map[string]*misbehaviour{}
	penalty_mu.Unlock()
	t.Cleanup(func() {
		penalty_mu.Lock()
		penalty_map = saved
		penalty_mu.Unlock()
	})
}

func r35_nonbanlist(t *testing.T, l []string) {
	saved := nonbanlist
	nonbanlist = l
	t.Cleanup(func() { nonbanlist = saved })
}

// a pipe peer whose Peer.Handshake answers with the given peer id
func r35_handshake_peer(t *testing.T, ip string, reply_id uint64) *Connection {
	t.Helper()
	a, b := net.Pipe()
	srv := rpc2.NewServer()
	srv.Handle("Peer.Handshake", func(client *rpc2.Client, args Handshake_Struct, reply *Handshake_Struct) error {
		reply.Fill()
		reply.Peer_ID = reply_id
		return nil
	})
	go srv.ServeCodec(NewCBORCodec(b))
	client := rpc2.NewClientWithCodec(NewCBORCodec(a))
	go client.Run()
	t.Cleanup(func() { a.Close(); b.Close() })
	return &Connection{Client: client, Conn: a, ConnTls: a, Addr: fake_addr(ip + ":11011"), logger: globals.Logger}
}

// B350 (a): a handshake reply carrying OUR id never joins the pool and is counted; any other id does join.
func TestR35SelfIDHandshakeReplyRefused(t *testing.T) {
	r26_sim_chain(t, 0)
	r28_clean_conns(t)
	defer save_peer_map()()
	before := peer_id_collisions_self.Get()
	self := r35_handshake_peer(t, "192.0.2.51", GetPeerID())
	self.dispatch_test_handshake()
	if IsAddressConnected("192.0.2.51") {
		t.Fatal("a peer answering with our own id joined the pool (it would escape Max_Peers, pings and the stuck sweep)")
	}
	if peer_id_collisions_self.Get() != before+1 {
		t.Fatalf("p2p_peer_id_collisions_total{kind=self} = %d, want %d", peer_id_collisions_self.Get(), before+1)
	}
	other := r35_handshake_peer(t, "192.0.2.52", 0x5eed)
	other.dispatch_test_handshake()
	if !IsAddressConnected("192.0.2.52") || other.Peer_ID != 0x5eed {
		t.Fatalf("an ordinary handshake was not pooled (id %x)", other.Peer_ID)
	}
	other.exit()
}

// B350 (b): an id already held by a live connection from another IP is counted at insert and admitted; the older
// connection keeps it in UniqueConnections (the broadcast set) and in the tx announce targets. The copy is NOT refused:
// a squatter that took an honest peer's id first must not keep that honest peer out of the pool (r35 verifier).
func TestR35DuplicatePeerIDKeepsOlder(t *testing.T) {
	r28_clean_conns(t)
	before := peer_id_collisions_duplicate.Get()
	now := time.Now()
	honest := out_conn("192.0.2.61")
	honest.Peer_ID, honest.Created = 0xabc, now.Add(-time.Minute)
	if !Connection_Add(honest) {
		t.Fatal("first connection refused")
	}
	copycat := out_conn("198.51.100.61")
	copycat.Peer_ID, copycat.Created = 0xabc, now
	if !Connection_Add(copycat) {
		t.Fatal("a second connection with a pooled id was refused (an id squatter could lock the honest peer out)")
	}
	if peer_id_collisions_duplicate.Get() != before+1 {
		t.Fatalf("p2p_peer_id_collisions_total{kind=duplicate} = %d, want %d", peer_id_collisions_duplicate.Get(), before+1)
	}
	if u := UniqueConnections(); u[0xabc] != honest {
		t.Fatal("the honest peer is not the broadcast target of its id")
	}
	found := false
	for _, v := range r35_unique_targets() {
		if v == honest {
			found = true
		}
	}
	if !found {
		t.Fatal("the honest peer left the announce targets")
	}
	// the squatter came FIRST: the honest peer that arrives later with its own (copied) id is still pooled
	squatter := out_conn("203.0.113.63")
	squatter.Peer_ID, squatter.Created = 0xdef, now.Add(-time.Minute)
	late := out_conn("192.0.2.63")
	late.Peer_ID, late.Created = 0xdef, now
	if !Connection_Add(squatter) || !Connection_Add(late) || !IsAddressConnected("192.0.2.63") {
		t.Fatal("an honest peer whose id a squatter took first was kept out of the pool")
	}
	if peer_id_collisions_duplicate.Get() != before+2 {
		t.Fatalf("p2p_peer_id_collisions_total{kind=duplicate} = %d, want %d", peer_id_collisions_duplicate.Get(), before+2)
	}
	// id 0 is the unset value: two connections without an id never collide
	cb := peer_id_collisions_duplicate.Get()
	a, b := out_conn("203.0.113.62"), out_conn("198.51.100.62")
	if !Connection_Add(a) || !Connection_Add(b) || peer_id_collisions_duplicate.Get() != cb {
		t.Fatal("id-less connections collided")
	}
}

func r35_unique_targets() (out []*Connection) {
	for _, v := range UniqueConnections() {
		out = append(out, v)
	}
	return
}

// B350 (c): whatever is already pooled, UniqueConnections keeps the OLDEST connection of an id, every time (upstream
// kept whichever sync.Map.Range visited last).
func TestR35UniqueConnectionsKeepsOldest(t *testing.T) {
	r28_clean_conns(t)
	now := time.Now()
	old := out_conn("192.0.2.71")
	old.Peer_ID, old.Created = 0x77, now.Add(-time.Hour)
	connection_map.Store(Address(old), old)
	for i := 0; i < 8; i++ {
		c := out_conn(fmt.Sprintf("198.51.100.%d", 71+i))
		c.Peer_ID, c.Created = 0x77, now.Add(time.Duration(i)*time.Second)
		connection_map.Store(Address(c), c)
	}
	for i := 0; i < 50; i++ {
		if UniqueConnections()[0x77] != old {
			t.Fatal("UniqueConnections did not keep the oldest connection of a shared id")
		}
	}
}

// B353 (P2P-11): the inbound netgroup cap holds at insert under a burst of concurrent handshakes.
func TestR35InboundNetgroupCapAtAdd(t *testing.T) {
	r28_clean_conns(t)
	r35_nonbanlist(t, nil)
	saved := inbound_group_cap_env
	inbound_group_cap_env = 3
	defer func() { inbound_group_cap_env = saved }()
	for i := 0; i < 2; i++ { // cap-1 already pooled
		c := out_conn(fmt.Sprintf("203.0.113.%d", 10+i))
		c.Incoming = true
		if !Connection_Add(c) {
			t.Fatal("pre-fill refused")
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	admitted := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := out_conn(fmt.Sprintf("203.0.113.%d", 100+i))
			c.Incoming = true
			if Connection_Add(c) {
				mu.Lock()
				admitted++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if admitted != 1 {
		t.Fatalf("%d of 8 concurrent inbound inserts admitted into a netgroup at cap-1, want exactly 1", admitted)
	}
	if n := inbound_group_count("203.0"); n != 3 {
		t.Fatalf("netgroup holds %d inbound, cap 3", n)
	}
}

// B351 (P2P-02): a PeerList is processed at most once per PEERLIST_MIN_INTERVAL per connection.
func TestR35PeerListThrottled(t *testing.T) {
	defer with_clean_tables(t)()
	c := out_conn("192.0.2.81")
	list := []Peer_Info{{Addr: "198.51.100.91:11011"}, {Addr: "198.51.100.92:11011"}}
	if !c.peerlist_allowed(time.Now()) {
		t.Fatal("first list refused")
	}
	gossip_list(list, 31, Address(c))
	if !IsPeerInList("198.51.100.91") {
		t.Fatal("first list not admitted")
	}
	before := peerlist_throttled.Get()
	c.update(&Common_Struct{PeerList: []Peer_Info{{Addr: "203.0.113.93:11011"}, {Addr: "203.0.113.94:11011"}}})
	if IsPeerInList("203.0.113.93") {
		t.Fatal("a second PeerList inside the window was processed")
	}
	if peerlist_throttled.Get() != before+1 {
		t.Fatal("throttled list not counted")
	}
	c.peerlist_at.Store(time.Now().Add(-PEERLIST_MIN_INTERVAL - time.Second).UnixNano())
	c.update(&Common_Struct{PeerList: []Peer_Info{{Addr: "203.0.113.93:11011"}, {Addr: "203.0.113.94:11011"}}})
	if !IsPeerInList("203.0.113.93") {
		t.Fatal("a list after the window was not processed")
	}
}

// B351 (P2P-02): one batch still honours the per-netgroup grey cap entry by entry and refuses quarantined entries.
func TestR35GossipBatchCaps(t *testing.T) {
	defer with_clean_tables(t)()
	var addrs []string
	for i := 0; i < 31; i++ {
		addrs = append(addrs, fmt.Sprintf("203.0.113.%d:11011", 1+i))
	}
	if got := peer_add_gossip_batch(addrs, "198.51.100.7"); got != MAX_GREY_PER_NETGROUP {
		t.Fatalf("one batch of 31 same-/16 entries admitted %d, the per-netgroup grey cap is %d", got, MAX_GREY_PER_NETGROUP)
	}
	quarantine_grey("192.0.2.200", time.Now())
	defer grey_quarantine_clear("192.0.2.200")
	if peer_add_gossip_batch([]string{"192.0.2.200:11011"}, "198.51.100.7") != 0 {
		t.Fatal("a quarantined entry was re-admitted by the batch")
	}
}

// a 31-entry PeerList against a full grey table (the P2P-02 cost case)
func BenchmarkR35PeerListBatch(b *testing.B) {
	peer_mutex.Lock()
	saved := peer_map
	peer_map = map[string]*Peer{}
	now := uint64(time.Now().Unix())
	// documentation addresses only (192.0.2.0/24 x 4 ports = 1,024 distinct entries; the census reads Address only)
	for i := 0; i < MAX_GREY_TOTAL; i++ {
		key := fmt.Sprintf("192.0.2.%d:%d", i%256, 20000+i/256)
		peer_map[key] = &Peer{Address: key, LastConnected: now}
	}
	peer_mutex.Unlock()
	defer func() { peer_mutex.Lock(); peer_map = saved; peer_mutex.Unlock() }()
	var addrs []string
	for i := 0; i < 31; i++ {
		addrs = append(addrs, fmt.Sprintf("203.0.113.%d:11011", i))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		peer_add_gossip_batch(addrs, "198.51.100.1")
	}
}

func r35_chunk(block_bytes []byte) *Block_Chunk {
	data := []byte("r35 chunk payload")
	ch := &Block_Chunk{BLOCK: block_bytes, DSIZE: uint(len(data)), CHUNK_ID: 0, CHUNK_COUNT: 30, CHUNK_NEED: 10, CHUNK_DATA: data}
	ch.CHUNK_HASH = make([]uint64, 30)
	ch.CHUNK_HASH[0] = crypto.Keccak256_64(data)
	copy(ch.BLID[:], []byte("r35-blid-0123456789abcdef0123456"))
	ch.HHash = ch.HeaderHash()
	return ch
}

// B351 (P2P-03): a chunk our GetObject did not ask for is dropped (chunk_map untouched) and scores malformed_request;
// an asked-for chunk is fed (here: its block does not decode, so feed_chunk scores undecodable and stores nothing).
func TestR35UnrequestedChunkDropped(t *testing.T) {
	r26_sim_chain(t, 0)
	r35_reset_penalties(t)
	ch := r35_chunk([]byte{0xff, 0x01})
	key := fmt.Sprintf("%x", ch.HHash)
	defer chunk_map.Delete(key)
	c := out_conn("192.0.2.101")
	before := p2p_unrequested_chunks.Get()
	c.process_object_response_want(Objects{Chunks: []Block_Chunk{*ch}}, 0, false, new_object_want(ObjectList{Tx_list: [][32]byte{{1}}}))
	if _, ok := chunk_map.Load(key); ok {
		t.Fatal("an unrequested chunk reached chunk_map")
	}
	if s := r35_score("192.0.2.101"); s != PENALTY_POINTS["malformed_request"] {
		t.Fatalf("unrequested chunk scored %v, want malformed_request (%v)", s, PENALTY_POINTS["malformed_request"])
	}
	if p2p_unrequested_chunks.Get() != before+1 {
		t.Fatal("p2p_unrequested_chunks_dropped_total not counted")
	}
	// a sync reply (want == nil) never asked for chunks
	c2 := out_conn("192.0.2.102")
	c2.process_object_response_want(Objects{Chunks: []Block_Chunk{*ch}}, 0, false, nil)
	if r35_score("192.0.2.102") != PENALTY_POINTS["malformed_request"] {
		t.Fatal("a chunk in a reply that asked for none was not refused")
	}
	// asked for: fed to feed_chunk
	c3 := out_conn("192.0.2.103")
	need := ObjectList{Chunk_list: [][32 + 1 + 32]byte{chunk_want_key(ch)}}
	c3.process_object_response_want(Objects{Chunks: []Block_Chunk{*ch}}, 0, false, new_object_want(need))
	if s := r35_score("192.0.2.103"); s != PENALTY_POINTS["undecodable"] {
		t.Fatalf("asked-for chunk with an undecodable block scored %v, want undecodable (%v)", s, PENALTY_POINTS["undecodable"])
	}
	if _, ok := chunk_map.Load(key); ok {
		t.Fatal("a chunk whose block does not decode left an entry in chunk_map")
	}
}

// B353 (P2P-10): slot writes under chunk_lock (feed_chunk's set_slot) and lock-free readers (is_chunk_exist,
// chunks_clean_up, the chunk_map scans) are synchronised. Meaningful under -race.
func TestR35ChunkSlotsRace(t *testing.T) {
	var hh [32]byte
	copy(hh[:], []byte("r35-race-hhash-0123456789abcdef0"))
	key := fmt.Sprintf("%x", hh)
	d := new(Chunks_Per_Block_Data)
	d.Created = time.Now()
	chunk_map.Store(key, d)
	defer chunk_map.Delete(key)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			chunk_lock.Lock()
			d.set_slot(i%int(MAX_CHUNKS), &Block_Chunk{HHash: hh, CHUNK_ID: uint(i % int(MAX_CHUNKS))})
			d.Lock()
			d.Created = time.Now()
			d.Unlock()
			chunk_lock.Unlock()
		}
		close(stop)
	}()
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = is_chunk_exist(hh, uint8(r))
				chunks_clean_up()
				is_already_chunked_by_us(crypto.Hash{}, 16, 32)
			}
		}(r)
	}
	wg.Wait()
	if is_chunk_exist(hh, 1) == nil {
		t.Fatal("slot write lost")
	}
}

// B351 (P2P-08): the per-netgroup heavy cap and the outbound reserve; neither refusal scores the asker.
func TestR35HeavyNetgroupCapAndReserve(t *testing.T) {
	r35_reset_penalties(t)
	r35_nonbanlist(t, nil)
	var rel []func()
	defer func() {
		for _, r := range rel {
			r()
		}
	}()
	take := func(c *Connection, n int) {
		for i := 0; i < n; i++ {
			r, ok, _ := c.acquire_heavy()
			if !ok {
				t.Fatalf("%s slot %d refused", Address(c), i)
			}
			rel = append(rel, r)
		}
	}
	inc := func(ip string) *Connection { c := out_conn(ip); c.Incoming = true; return c }
	// one netgroup: two connections hold its 16 slots, a third connection of the same /16 is refused (not scored)
	take(inc("192.0.2.1"), MAX_HEAVY_PER_CONNECTION)
	take(inc("192.0.2.2"), MAX_HEAVY_PER_CONNECTION)
	third := inc("192.0.2.3")
	if err := heavy(third, "Peer.GetObject", func() error { return nil }); !errors.Is(err, ErrBusy) {
		t.Fatalf("a netgroup past MAX_HEAVY_PER_NETGROUP still got a slot: %v", err)
	}
	if r35_score("192.0.2.3") != 0 {
		t.Fatal("a netgroup refusal scored the asker")
	}
	// fill the inbound share with the other two netgroups
	take(inc("198.51.100.1"), MAX_HEAVY_PER_CONNECTION)
	take(inc("198.51.100.2"), MAX_HEAVY_PER_CONNECTION)
	take(inc("203.0.113.1"), MAX_HEAVY_PER_CONNECTION)
	take(inc("203.0.113.2"), MAX_HEAVY_PER_CONNECTION)
	if len(heavy_inbound) != MAX_HEAVY_GLOBAL-HEAVY_OUTBOUND_RESERVE {
		t.Fatalf("inbound share holds %d", len(heavy_inbound))
	}
	if _, ok, own := inc("127.0.0.2").acquire_heavy(); ok || own {
		t.Fatal("an inbound connection got a slot of the outbound reserve")
	}
	out := out_conn("127.0.0.3") // a connection we dialed: the reserve is its
	if r, ok, _ := out.acquire_heavy(); !ok {
		t.Fatal("our own outgoing peer found no heavy slot")
	} else {
		r()
	}
}

// B351 (P2P-09): a light handler beyond its per-connection cap answers ErrBusy at once, unscored; a released slot is
// reusable.
func TestR35LightHandlerCap(t *testing.T) {
	r35_reset_penalties(t)
	c := out_conn("192.0.2.111")
	k := LIGHT_NOTIFY_MINIBLOCK
	hold := make(chan struct{})
	var started, done sync.WaitGroup
	for i := int32(0); i < LIGHT_CAPS[k]; i++ {
		started.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			light(c, k, func() error { started.Done(); <-hold; return nil })
		}()
	}
	started.Wait()
	if err := light(c, k, func() error { return nil }); !errors.Is(err, ErrBusy) {
		t.Fatalf("handler beyond the cap ran: %v", err)
	}
	if r35_score("192.0.2.111") != 0 {
		t.Fatal("a light-cap refusal was scored")
	}
	close(hold)
	done.Wait()
	ran := false
	if err := light(c, k, func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatal("slots not released")
	}
	if light(nil, k, func() error { return nil }) != nil {
		t.Fatal("a nil connection must call through")
	}
}

// B351 (P2P-08): GetObject stops building a reply whose raw bytes pass the receiver's frame limit.
func TestR35GetObjectReplyBudget(t *testing.T) {
	ch := r26_sim_chain(t, 3)
	top := ch.Get_Top_ID()
	saved := getobject_reply_byte_budget
	defer func() { getobject_reply_byte_budget = saved }()
	c := out_conn("192.0.2.121")
	var reply Objects
	if err := c.GetObject(ObjectList{Block_list: [][32]byte{top}}, &reply); err != nil || len(reply.CBlocks) != 1 {
		t.Fatalf("within the budget: err %v, %d blocks", err, len(reply.CBlocks))
	}
	getobject_reply_byte_budget = 8
	before := getobject_reply_over_budget.Get()
	reply = Objects{}
	if err := c.GetObject(ObjectList{Block_list: [][32]byte{top}}, &reply); !errors.Is(err, ErrReplyTooLarge) {
		t.Fatalf("a reply past the budget was built: err %v", err)
	}
	if getobject_reply_over_budget.Get() != before+1 {
		t.Fatal("over-budget reply not counted")
	}
	if getobject_reply_byte_budget != 8 || saved != 5*uint64(10*1024*1024+256*1024) {
		t.Fatalf("the default budget must be the receiver frame limit, got %d", saved)
	}
}

// B352 (P2P-04): the ban truth table, source x never-ban x exact/subnet.
func TestR35BanTruthTable(t *testing.T) {
	r27_reset_bans(t)
	r35_nonbanlist(t, []string{"203.0.113.5:11011"})
	const seed, other = "203.0.113.5", "203.0.113.6"
	type row struct {
		source, target       string
		want_err             bool
		seed_banned, other_b bool
	}
	rows := []row{
		{BAN_SOURCE_SCORE, seed, true, false, false},
		{BAN_SOURCE_V2, seed, true, false, false},
		{BAN_SOURCE_UNATTRIBUTED, seed, true, false, false},
		{BAN_SOURCE_OPERATOR, seed, false, true, false}, // the operator's decision (two-node playbook)
		{BAN_SOURCE_SCORE, other, false, false, true},
		{BAN_SOURCE_OPERATOR, other, false, false, true},
		{BAN_SOURCE_V2, "203.0.113.0/24", false, false, true}, // an automatic subnet ban exempts the seed inside it
		{BAN_SOURCE_OPERATOR, "203.0.113.0/24", false, true, true},
	}
	for i, r := range rows {
		ban_mutex.Lock()
		ban_map, ban_meta = map[string]uint64{}, map[string]ban_info{}
		ban_gen++
		ban_mutex.Unlock()
		err := Ban_Address_Reason(r.target, 600, r.source, "r35")
		if (err != nil) != r.want_err {
			t.Fatalf("row %d (%s bans %s): err %v", i, r.source, r.target, err)
		}
		if r.want_err && !errors.Is(err, ErrNeverBan) {
			t.Fatalf("row %d: wrong error %v", i, err)
		}
		if got := IsAddressInBanList(seed); got != r.seed_banned {
			t.Fatalf("row %d (%s bans %s): seed banned = %v, want %v", i, r.source, r.target, got, r.seed_banned)
		}
		if got := IsAddressInBanList(other); got != r.other_b {
			t.Fatalf("row %d (%s bans %s): other banned = %v, want %v", i, r.source, r.target, got, r.other_b)
		}
	}
	// an automatic ban of the seed loaded from an old ban_list.json (no source) does not apply either
	ban_mutex.Lock()
	ban_map, ban_meta = map[string]uint64{seed: uint64(time.Now().Unix()) + 600}, map[string]ban_info{}
	ban_gen++
	ban_mutex.Unlock()
	if IsAddressInBanList(seed) {
		t.Fatal("an unattributed stored ban of a seed applied")
	}
}

// B352 (P2P-05): unban reports the truth: a subnet-covered address is an error naming the subnet (nothing removed),
// an uncanonical form removes the canonical key, an exact key under a subnet reports the subnet that still covers it.
func TestR35UnbanTruth(t *testing.T) {
	r27_reset_bans(t)
	r35_nonbanlist(t, nil)
	Ban_Address_Reason("203.0.113.0/24", 600, BAN_SOURCE_OPERATOR, "r35")
	removed, still, err := UnBan_Address_Key("203.0.113.9")
	if err == nil || removed != "" || len(still) != 1 || still[0] != "203.0.113.0/24" || !strings.Contains(err.Error(), "203.0.113.0/24") {
		t.Fatalf("unban inside a subnet: removed %q still %v err %v", removed, still, err)
	}
	if !IsAddressInBanList("203.0.113.9") {
		t.Fatal("the subnet ban was lost")
	}
	Ban_Address_Reason("203.0.113.9", 600, BAN_SOURCE_OPERATOR, "r35")
	removed, still, err = UnBan_Address_Key("::ffff:203.0.113.9")
	if err != nil || removed != "203.0.113.9" || len(still) != 1 {
		t.Fatalf("uncanonical unban: removed %q still %v err %v", removed, still, err)
	}
	Ban_Address_Reason("198.51.100.4", 600, BAN_SOURCE_OPERATOR, "r35")
	if removed, still, err = UnBan_Address_Key("198.51.100.4"); err != nil || removed != "198.51.100.4" || len(still) != 0 || IsAddressInBanList("198.51.100.4") {
		t.Fatalf("plain unban: removed %q still %v err %v", removed, still, err)
	}
	if _, _, err = UnBan_Address_Key("198.51.100.4"); err == nil {
		t.Fatal("unbanning an address that is not banned succeeded")
	}
}

// B352 (P2P-07): never_ban never resolves (a blocking resolver cannot stall it, or add_penalty under penalty_mu); a
// failed lookup is not stored and is retried; a later failure keeps the last good answer.
func TestR35NeverBanNoDNSUnderLocks(t *testing.T) {
	r35_reset_penalties(t)
	r35_nonbanlist(t, []string{"seed.example.invalid:40401"})
	saved_lookup, saved_names := never_ban_lookup, never_ban_names.Load()
	defer func() { never_ban_lookup = saved_lookup; never_ban_names.Store(saved_names) }()
	never_ban_names.Store(map[string][]string{})
	var calls int
	var mu sync.Mutex
	block := make(chan struct{})
	never_ban_lookup = func(ctx context.Context, host string) ([]string, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		select {
		case <-block:
		case <-ctx.Done():
		}
		return nil, ctx.Err()
	}
	start := time.Now()
	if never_ban("203.0.113.20") {
		t.Fatal("an unresolved name matched")
	}
	add_penalty("203.0.113.20", "busy", time.Now())
	if time.Since(start) > time.Second || calls != 0 {
		t.Fatalf("never_ban resolved under the caller's locks (%d lookups, %s)", calls, time.Since(start))
	}
	if failed := refresh_never_ban_names(20 * time.Millisecond); failed != 1 {
		t.Fatalf("failed = %d", failed)
	}
	if _, ok := never_ban_names.Load()["seed.example.invalid"]; ok {
		t.Fatal("a failed lookup was stored")
	}
	never_ban_lookup = func(ctx context.Context, host string) ([]string, error) { return []string{"203.0.113.20"}, nil }
	if refresh_never_ban_names(time.Second) != 0 || !never_ban("203.0.113.20") {
		t.Fatal("a retried lookup did not exempt the resolved address")
	}
	never_ban_lookup = func(ctx context.Context, host string) ([]string, error) { return nil, errors.New("SERVFAIL") }
	if refresh_never_ban_names(time.Second) != 1 || !never_ban("203.0.113.20") {
		t.Fatal("a later failure dropped the last good answer")
	}
	close(block)
}

// B353 (P2P-14): the whole never-ban list (seeds, exclusive, priority) is built in P2P_Init before any p2p goroutine
// starts, and P2P_engine no longer appends to it.
func TestR35NonbanlistBuiltBeforeGoroutines(t *testing.T) {
	l := build_nonbanlist(true, map[string]interface{}{"--add-exclusive-node": []string{"192.0.2.9:11011"}, "--add-priority-node": []string{"198.51.100.9:11011"}})
	joined := strings.Join(l, ",")
	if !strings.Contains(joined, "192.0.2.9:11011") || !strings.Contains(joined, "198.51.100.9:11011") || len(l) < 3 {
		t.Fatalf("build_nonbanlist = %v", l)
	}
	src := r35_read(t, "controller.go")
	init_at, srv_at := strings.Index(src, "nonbanlist = build_nonbanlist(globals.IsMainnet(), globals.Arguments)\n\tif len(never_ban_hostnames())"), strings.Index(src, "go P2P_Server_v2()")
	if init_at < 0 || srv_at < 0 || init_at > srv_at {
		t.Fatal("the never-ban list is not complete before P2P_Server_v2 starts")
	}
	// --sync-node's seed dialler reads the list too (IsAddressInBanList): it starts only after the final build
	init_body := src[:srv_at] // P2P_Init up to `go P2P_Server_v2()` (P2P_engine starts its own seed dialler later)
	if seed_at := strings.Index(init_body, "go maintain_seed_node_connection()"); seed_at < 0 || seed_at < init_at || strings.Count(init_body, "go maintain_seed_node_connection()") != 1 {
		t.Fatal("maintain_seed_node_connection starts before the never-ban list is final")
	}
	if strings.Contains(src, "nonbanlist = append(") {
		t.Fatal("something appends to nonbanlist after start")
	}
}

// B354: a one-block GetObject reply is length-checked and decoded with scoring, never ConvertCBlock_To_CompleteBlock's
// panic.
func TestR35CblockFromReply(t *testing.T) {
	r35_reset_penalties(t)
	c := out_conn("192.0.2.131")
	if _, err := c.cblock_from_reply(Objects{}); err == nil || r35_score("192.0.2.131") != PENALTY_POINTS["malformed_request"] {
		t.Fatalf("an empty reply: err %v score %v", err, r35_score("192.0.2.131"))
	}
	ch := r26_sim_chain(t, 1)
	good, lerr := ch.Load_BL_FROM_ID(ch.Get_Top_ID())
	if lerr != nil {
		t.Fatal(lerr)
	}
	bad := *good
	bad.Tx_hashes = []crypto.Hash{{1}}
	c2 := out_conn("192.0.2.132")
	_, err := c2.cblock_from_reply(Objects{CBlocks: []Complete_Block{{Block: bad.Serialize(), Txs: [][]byte{{0xde, 0xad}}}}})
	if err == nil || r35_score("192.0.2.132") != PENALTY_POINTS["undecodable"] || !strings.Contains(strings.ToLower(err.Error()), "transaction") {
		t.Fatalf("an undecodable tx: err %v score %v", err, r35_score("192.0.2.132"))
	}
	c3 := out_conn("192.0.2.133")
	cbl, err := c3.cblock_from_reply(Objects{CBlocks: []Complete_Block{{Block: good.Serialize()}}})
	if err != nil || cbl.Bl == nil || r35_score("192.0.2.133") != 0 {
		t.Fatalf("a good reply: err %v score %v", err, r35_score("192.0.2.133"))
	}
}

// B354 (P2P-13): sync_chain's rewind-and-verify branch stays unreachable: the outer pop_count is declared and never
// assigned (the SyncNode branch shadows it). If someone wires it up, this test says so and the branch must be
// re-reviewed (it then needs a chain test of its own).
func TestR35SyncRewindBranchUnreachable(t *testing.T) {
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, "chain_sync.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var outer *ast.Object
	assigned := 0
	ast.Inspect(f, func(n ast.Node) bool {
		fd, ok := n.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "sync_chain" {
			return true
		}
		ast.Inspect(fd.Body, func(m ast.Node) bool {
			switch x := m.(type) {
			case *ast.ValueSpec:
				for _, id := range x.Names {
					if id.Name == "pop_count" && outer == nil {
						outer = id.Obj
					}
				}
			case *ast.AssignStmt:
				for _, l := range x.Lhs {
					if id, ok := l.(*ast.Ident); ok && id.Name == "pop_count" && outer != nil && id.Obj == outer {
						assigned++
					}
				}
			case *ast.IncDecStmt:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == "pop_count" && outer != nil && id.Obj == outer {
					assigned++
				}
			}
			return true
		})
		return false
	})
	if outer == nil {
		t.Fatal("sync_chain no longer declares the outer pop_count: re-review the rewind branch")
	}
	if assigned != 0 {
		t.Fatalf("the outer pop_count is assigned %d time(s): the rewind branch is live, re-review it", assigned)
	}
	if !strings.Contains(r35_read(t, "chain_sync.go"), "cbl, err := connection.cblock_from_reply(oresponse)") {
		t.Fatal("the rewind branch reads its reply without cblock_from_reply")
	}
}
