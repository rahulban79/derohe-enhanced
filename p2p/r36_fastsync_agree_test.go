package p2p

// R36 GT-B131: the opt-in K-of-N fastsync tree-hash agreement (chain_bootstrap.go fastsync_agree_check) against
// in-process fake peers. Default off must not touch a peer or the store; a planted dissenting peer under K = N must
// refuse; K-of-N agreement must accept; one vote per host; stock peers (zero hash) abstain; malformed values fail
// closed; the serving side answers only the probe shape.

import (
	"errors"
	"strings"
	"testing"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/globals"
)

func r36_peer(ip string, id uint64) *Connection {
	c := &Connection{Addr: fake_addr(ip + ":11011"), logger: globals.Logger, Peer_ID: id}
	c.State.Store(ACTIVE)
	return c
}

// r36_fakes swaps the effects for fakes: peers in order, their answers by host, our local hash.
func r36_fakes(t *testing.T, local [32]byte, peers []*Connection, answers map[string][32]byte, fail map[string]bool) *int {
	t.Helper()
	sp, sa, sl := agree_peers, ask_tree_hash, local_state_hash
	t.Cleanup(func() { agree_peers, ask_tree_hash, local_state_hash = sp, sa, sl })
	asked := new(int)
	agree_peers = func(boot *Connection, n int) []*Connection {
		if len(peers) > n {
			return peers[:n]
		}
		return peers
	}
	ask_tree_hash = func(c *Connection, topo int64) ([32]byte, error) {
		*asked++
		if topo != 7_930_065 {
			t.Fatalf("probe asked topo %d", topo)
		}
		if fail[Address(c)] {
			return [32]byte{}, errors.New("timeout")
		}
		return answers[Address(c)], nil
	}
	local_state_hash = func() ([32]byte, error) { return local, nil }
	return asked
}

var r36_good, r36_bad = [32]byte{1, 2, 3}, [32]byte{9, 9, 9}

func TestR36FastsyncAgreeDefaultOff(t *testing.T) {
	sp, sa, sl := agree_peers, ask_tree_hash, local_state_hash
	defer func() { agree_peers, ask_tree_hash, local_state_hash = sp, sa, sl }()
	agree_peers = func(*Connection, int) []*Connection { t.Fatal("default off asked for peers"); return nil }
	ask_tree_hash = func(*Connection, int64) ([32]byte, error) {
		t.Fatal("default off probed a peer")
		return [32]byte{}, nil
	}
	local_state_hash = func() ([32]byte, error) { t.Fatal("default off read the store"); return [32]byte{}, nil }
	for _, v := range []string{"", "  "} {
		if err := fastsync_agree_check(nil, 7_930_065, v); err != nil {
			t.Fatalf("%q: %v", v, err)
		}
	}
	t.Setenv(FASTSYNC_AGREE_ENV, "")
	if err := fastsync_agree_gate(nil, 7_930_065); err != nil {
		t.Fatalf("gate with the variable empty: %v", err)
	}
}

func TestR36FastsyncAgreeDissentRefused(t *testing.T) {
	peers := []*Connection{r36_peer("203.0.113.1", 1), r36_peer("203.0.113.2", 2), r36_peer("203.0.113.3", 3)}
	ans := map[string][32]byte{"203.0.113.1": r36_good, "203.0.113.2": r36_good, "203.0.113.3": r36_bad} // planted dissent
	asked := r36_fakes(t, r36_good, peers, ans, nil)
	err := fastsync_agree_check(peers[0], 7_930_065, "3/3")
	if err == nil || !strings.Contains(err.Error(), "2 of 3") || !strings.Contains(err.Error(), "1 dissent") {
		t.Fatalf("a dissenting peer under 3/3 was not refused: %v", err)
	}
	if *asked != 3 {
		t.Fatalf("asked %d peers, want 3", *asked)
	}
	// the same peers under 2/3: two agree with our hash, the dissent is outvoted
	if err := fastsync_agree_check(peers[0], 7_930_065, "2/3"); err != nil {
		t.Fatalf("2 of 3 agreeing was refused: %v", err)
	}
	// our own hash is the minority: two peers serve another tree
	ans["203.0.113.2"] = r36_bad
	if err := fastsync_agree_check(peers[0], 7_930_065, "2/3"); err == nil {
		t.Fatal("our snapshot accepted while 2 of 3 peers serve another tree")
	}
}

func TestR36FastsyncAgreeAccepted(t *testing.T) {
	peers := []*Connection{r36_peer("203.0.113.1", 1), r36_peer("198.51.100.2", 2), r36_peer("192.0.2.3", 3), r36_peer("192.0.2.4", 4)}
	ans := map[string][32]byte{}
	for _, p := range peers {
		ans[Address(p)] = r36_good
	}
	asked := r36_fakes(t, r36_good, peers, ans, nil)
	if err := fastsync_agree_check(peers[0], 7_930_065, "3/3"); err != nil {
		t.Fatalf("3 agreeing peers refused: %v", err)
	}
	if *asked != 3 {
		t.Fatalf("N = 3 asked %d peers", *asked)
	}
	if err := fastsync_agree_check(peers[0], 7_930_065, "2"); err != nil { // "K" alone: N = K
		t.Fatalf("K=2: %v", err)
	}
}

func TestR36FastsyncAgreeOneVotePerHostAndAbstain(t *testing.T) {
	// two connections of one host count once (a peer cannot vote twice through two connections)
	peers := []*Connection{r36_peer("203.0.113.1", 1), r36_peer("203.0.113.1", 2), r36_peer("203.0.113.7", 3)}
	ans := map[string][32]byte{"203.0.113.1": r36_good} // .7 is a stock peer: zero hash
	r36_fakes(t, r36_good, peers, ans, nil)
	err := fastsync_agree_check(peers[0], 7_930_065, "2/3")
	if err == nil || !strings.Contains(err.Error(), "1 abstain") {
		t.Fatalf("a host voting twice, or a stock peer, made 2 votes: %v", err)
	}
	if m, d, a, ok := tree_agreement(r36_good, []tree_vote{{Host: "x", Hash: r36_good}, {Host: "y", Err: errors.New("t")}, {Host: "", Hash: r36_good}}, 1); !ok || m != 1 || d != 0 || a != 1 {
		t.Fatalf("tree_agreement: matched %d dissent %d abstain %d ok %v", m, d, a, ok)
	}
	// an unreadable / zero local hash is never agreement, even with peers that also answer zero
	if _, _, _, ok := tree_agreement([32]byte{}, []tree_vote{{Host: "x"}}, 1); ok {
		t.Fatal("zero local hash agreed")
	}
	// a peer whose probe fails abstains
	r36_fakes(t, r36_good, peers[2:], ans, map[string]bool{"203.0.113.7": true})
	if err := fastsync_agree_check(peers[2], 7_930_065, "1"); err == nil {
		t.Fatal("a failed probe counted as agreement")
	}
}

func TestR36FastsyncAgreeMalformedFailsClosed(t *testing.T) {
	r36_fakes(t, r36_good, nil, nil, nil)
	for _, v := range []string{"0", "3/2", "x", "1/x", "1/17", "-1"} {
		if err := fastsync_agree_check(nil, 7_930_065, v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	if c, on, err := parse_fastsync_agree("2/5"); !on || err != nil || c.K != 2 || c.N != 5 {
		t.Fatalf("2/5 parsed as %+v %v %v", c, on, err)
	}
}

func TestR36TreeProbeShapeOnly(t *testing.T) {
	probe := Request_Tree_Section_Struct{Topo: 10, TreeName: []byte(config.BALANCE_TREE), Section: make([]byte, 32), SectionLength: TREE_PROBE_BITS}
	if !is_tree_probe(probe) {
		t.Fatal("the probe is not recognised")
	}
	for _, r := range []Request_Tree_Section_Struct{
		{Topo: 10, TreeName: []byte(config.BALANCE_TREE), Section: make([]byte, 32), SectionLength: 12}, // a bootstrap chunk
		{Topo: 10, TreeName: []byte(config.SC_META), Section: make([]byte, 32), SectionLength: TREE_PROBE_BITS},
		{Topo: 10, TreeName: []byte(config.BALANCE_TREE), Section: make([]byte, 8), SectionLength: TREE_PROBE_BITS},
	} {
		if is_tree_probe(r) {
			t.Fatalf("a non-probe request is answered with a state hash: %+v", r)
		}
		var resp Response_Tree_Section_Struct
		fill_tree_probe_hash(r, &resp, 1) // must return before touching the chain (nil in this test)
		if resp.StateHash != ([32]byte{}) {
			t.Fatal("a non-probe response carries a state hash")
		}
	}
}

func TestR36AgreePeersServingFirstDistinctHosts(t *testing.T) {
	saved := map[interface{}]interface{}{}
	connection_map.Range(func(k, v interface{}) bool { saved[k] = v; connection_map.Delete(k); return true })
	defer func() {
		connection_map.Range(func(k, v interface{}) bool { connection_map.Delete(k); return true })
		for k, v := range saved {
			connection_map.Store(k, v)
		}
	}()
	boot := r36_peer("203.0.113.50", 50)
	for i, ip := range []string{"192.0.2.9", "192.0.2.1", "198.51.100.5"} {
		c := r36_peer(ip, uint64(100+i))
		connection_map.Store(Address(c), c)
	}
	connection_map.Store(Address(boot), boot)
	dup := r36_peer("192.0.2.1", 200) // a second connection of one host (another Peer_ID): asked once
	connection_map.Store("dup-192.0.2.1", dup)
	got := agree_peers(boot, 3)
	if len(got) != 3 || got[0] != boot {
		t.Fatalf("serving peer not first or wrong count: %d", len(got))
	}
	hosts := map[string]bool{}
	for _, c := range got {
		if hosts[Address(c)] {
			t.Fatal("a host listed twice")
		}
		hosts[Address(c)] = true
	}
	if !hosts["192.0.2.1"] || !hosts["192.0.2.9"] {
		t.Fatalf("peers not taken in host order: %v", hosts)
	}
}
