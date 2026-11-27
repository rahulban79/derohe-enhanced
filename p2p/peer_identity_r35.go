package p2p

// Round 35 (B350, R35-B15 / GT-B159; B353, R35-B18): peer identity and admission at insert.
//
// Peer_ID is a random number each node picks (peer.go) and sends in its handshake; nothing authenticates it. Before
// r35 it was nonetheless the self filter of Peer_Count, Peer_Direction_Count (the Max_Peers gate), ping_loop and the
// stuck sweep, and the dedup key of UniqueConnections (the broadcast target set). Two consequences:
//   - a peer answering our handshake with OUR id was invisible to the Max_Peers gate, never pinged and never swept;
//   - a peer copying an honest peer's id collided with it in UniqueConnections, and sync.Map iteration order decided
//     which of the two received blocks, miniblocks and txs (and relays of objects from that id skipped both).
// Policy now (local, non-consensus):
//   - a handshake reply carrying our own id is refused (a genuine self-connection is useless anyway), counted as
//     p2p_peer_id_collisions_total{kind="self"};
//   - Peer_ID is set BEFORE Connection_Add, and an insert whose id another live connection from a different IP
//     already holds is counted as kind="duplicate" and ADMITTED (r35 verifier): refusing it let a peer that learned
//     an honest peer's id (from that peer's own handshake reply) and connected first keep the honest peer out of our
//     pool in both directions, a worse lever than the broadcast collision being fixed;
//   - every handshaken connection counts toward Max_Peers and is pinged and swept, whatever its id;
//   - UniqueConnections keeps the oldest connection on any residual collision (deterministic).
// The id 0 is the zero value of a connection whose id was never set (unit tests build such connections); it never
// collides. An honest node draws 0 with probability 2^-64, and a peer choosing 0 only merges with other 0-id peers.
//
// Admission at insert: admit_inbound (controller.go) checks the inbound netgroup cap at ACCEPT, but a connection
// joins connection_map only after its handshake (2 s and more later), so a burst of sessions from one netgroup all
// passed the count. The same cap and the OnConnect Max_Peers gate are re-checked under conn_add_mu at insert.

import "github.com/deroproject/derohe/metrics"

var peer_id_collisions_self = metrics.Set.NewCounter(`p2p_peer_id_collisions_total{kind="self"}`)
var peer_id_collisions_duplicate = metrics.Set.NewCounter(`p2p_peer_id_collisions_total{kind="duplicate"}`)
var inbound_refused_at_add = metrics.Set.NewCounter("p2p_inbound_refused_at_add_total")

// handshake_reply_is_self reports whether a handshake reply carries our own peer id (counted).
func handshake_reply_is_self(response *Handshake_Struct) bool {
	if response.Peer_ID == GetPeerID() {
		peer_id_collisions_self.Inc()
		return true
	}
	return false
}

// peer_id_holder returns a live pooled connection from another IP that already holds c's peer id (nil: none).
// Caller holds conn_add_mu.
func peer_id_holder(c *Connection) (holder *Connection) {
	if c.Peer_ID == 0 {
		return nil
	}
	ip := Address(c)
	connection_map.Range(func(k, value interface{}) bool {
		v := value.(*Connection)
		if v != c && v.Peer_ID == c.Peer_ID && v.exited.Load() == 0 && Address(v) != ip {
			holder = v
			return false
		}
		return true
	})
	return
}

// older_connection reports whether a was pooled before b (ties: the lower address, so the choice is deterministic).
func older_connection(a, b *Connection) bool {
	if !a.Created.Equal(b.Created) {
		return a.Created.Before(b.Created)
	}
	return Address(a) < Address(b)
}

// inbound_admissible_at_add re-checks, at insert, the inbound netgroup cap of admit_inbound and the Max_Peers gate
// of OnConnect (both counted over the pool, which is exact only here). Caller holds conn_add_mu.
func inbound_admissible_at_add(c *Connection) bool {
	ip := Address(c)
	if g := inbound_group(ip); g != "" && inbound_group_count(g) >= inbound_group_cap(g) {
		inbound_refused_at_add.Inc()
		c.logger.V(2).Info("incoming connection refused at insert: netgroup already holds its inbound share", "ip", ip, "netgroup", g)
		return false
	}
	pooled := int64(0)
	connection_map.Range(func(k, value interface{}) bool {
		if value.(*Connection).exited.Load() == 0 {
			pooled++
		}
		return true
	})
	if pooled > Max_Peers { // the OnConnect rule (in+out > Max_Peers refuses), on the pool as it is now
		inbound_refused_at_add.Inc()
		c.logger.V(2).Info("incoming connection refused at insert: peer limit reached", "ip", ip, "max_peers", Max_Peers)
		return false
	}
	return true
}
