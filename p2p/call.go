// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
package p2p

// Bounded outgoing calls and bounded concurrent heavy requests.
//
// Outgoing: rpc2's Client.Call is CallWithContext(context.Background()), so a peer that keeps answering pings but
// never answers one request left our goroutine (and the decoded request) waiting for the life of the connection,
// and the LastObjectRequestTime watchdog meant for that is written but never read (discovery p2p-security-05).
//
// Incoming: rpc2 runs every request on its own goroutine with no limit, and GetObject, ChangeSet, TreeSection and
// Chain do expensive work for a cheap request (discovery p2p-security-01). Cap them per connection and globally;
// beyond the cap answer "busy" at once instead of queueing, and score it lightly.

import "context"
import "errors"
import "fmt"
import "sync"
import "time"

import "github.com/deroproject/derohe/metrics"

// per-method timeouts; bootstrap calls get the longest (a slow peer was measured at 38 s per tree-section chunk)
var CALL_TIMEOUTS = map[string]time.Duration{
	"Peer.NotifyINV":       10 * time.Second,
	"Peer.NotifyMiniBlock": 10 * time.Second,
	"Peer.GetObject":       30 * time.Second,
	"Peer.Chain":           60 * time.Second,
	"Peer.ChangeSet":       120 * time.Second,
	"Peer.TreeSection":     120 * time.Second,
}

const DEFAULT_CALL_TIMEOUT = 60 * time.Second

var NOTIFICATIONS = map[string]bool{"Peer.NotifyINV": true, "Peer.NotifyMiniBlock": true}

func call_timeout(method string) time.Duration {
	if d, ok := CALL_TIMEOUTS[method]; ok {
		return d
	}
	return DEFAULT_CALL_TIMEOUT
}

// call is Client.Call with a deadline. A timeout is counted and scored; what to do with the connection stays with
// the caller, exactly as for any other error.
func (c *Connection) call(method string, args interface{}, reply interface{}) error {
	return c.call_timeout(method, call_timeout(method), args, reply)
}

// call_timeout is call with an explicit deadline (pipelined bootstrap requests: bootstrap_pipeline.go)
func (c *Connection) call_timeout(method string, timeout time.Duration, args interface{}, reply interface{}) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := c.Client.CallWithContext(ctx, method, args, reply)
	if errors.Is(err, context.DeadlineExceeded) {
		metrics.Set.GetOrCreateCounter(fmt.Sprintf(`p2p_call_timeouts_total{method="%s"}`, method)).Inc()
		// a notification's reply waits for the peer to fetch and VALIDATE what we announced (its NotifyINV handler
		// calls GetObject back and adds the block before answering): slowness there is not misbehaviour, and the
		// timeouts of one block's chunk INVs arrive together. Score only fetches, where a missing answer is the peer's.
		if !NOTIFICATIONS[method] {
			c.penalize("timeout")
		}
		return fmt.Errorf("%s: no answer within %s: %w", method, timeout, err)
	}
	return err
}

const MAX_HEAVY_PER_CONNECTION = 8 // concurrent GetObject/ChangeSet/TreeSection/Chain handlers one peer may run
const MAX_HEAVY_GLOBAL = 64        // across all peers

// r35 (B351, P2P-08): with only the two caps above, 8 connections that each keep 8 heavy requests running held the
// whole global pool, and as a full global pool is not their fault nobody was scored. Two more caps:
//   - MAX_HEAVY_PER_NETGROUP: one netgroup (IPv4 /16, IPv6 /32; diversity.go netgroup) holds at most this many slots;
//     non-public addresses and seed/priority/exclusive nodes have no netgroup here (as for the inbound cap);
//   - HEAVY_OUTBOUND_RESERVE: connections WE dialed (peers we chose) may use the whole pool, inbound ones all but this
//     reserve, so our own outgoing peers always find a slot.
//
// Neither refusal scores the asker (other connections' load); only its own per-connection excess does, as before.
const MAX_HEAVY_PER_NETGROUP = 16
const HEAVY_OUTBOUND_RESERVE = 16

var heavy_global = make(chan struct{}, MAX_HEAVY_GLOBAL)
var heavy_inbound = make(chan struct{}, MAX_HEAVY_GLOBAL-HEAVY_OUTBOUND_RESERVE)

var heavy_groups = struct {
	sync.Mutex
	m map[string]int
}{m: map[string]int{}}

var ErrBusy = errors.New("busy: too many concurrent requests, retry later")

// heavy_group is the netgroup a connection's heavy slots are counted under ("" = not capped by netgroup).
func heavy_group(c *Connection) string {
	ip := Address(c)
	g := netgroup(ip)
	if g == "" || never_ban(ip) {
		return ""
	}
	return g
}

func heavy_group_take(g string) bool {
	if g == "" {
		return true
	}
	heavy_groups.Lock()
	defer heavy_groups.Unlock()
	if heavy_groups.m[g] >= MAX_HEAVY_PER_NETGROUP {
		return false
	}
	heavy_groups.m[g]++
	return true
}

func heavy_group_give(g string) {
	if g == "" {
		return
	}
	heavy_groups.Lock()
	defer heavy_groups.Unlock()
	if heavy_groups.m[g]--; heavy_groups.m[g] <= 0 {
		delete(heavy_groups.m, g) // bounded: only groups holding a slot right now have an entry
	}
}

// acquire_heavy takes a slot for a heavy handler without waiting; release with the returned func. own_cap reports
// which limit refused: this peer's own (its fault) or a shared one (other peers' load, not its fault).
func (c *Connection) acquire_heavy() (release func(), ok bool, own_cap bool) {
	c.heavy_once.Do(func() { c.heavy = make(chan struct{}, MAX_HEAVY_PER_CONNECTION) })
	select {
	case c.heavy <- struct{}{}:
	default:
		return nil, false, true
	}
	g := heavy_group(c)
	if !heavy_group_take(g) {
		<-c.heavy
		heavy_refusals("netgroup")
		return nil, false, false
	}
	inbound := c.Incoming
	if inbound {
		select {
		case heavy_inbound <- struct{}{}:
		default:
			heavy_group_give(g)
			<-c.heavy
			heavy_refusals("inbound_share")
			return nil, false, false
		}
	}
	select {
	case heavy_global <- struct{}{}:
	default:
		if inbound {
			<-heavy_inbound
		}
		heavy_group_give(g)
		<-c.heavy
		heavy_refusals("global")
		return nil, false, false
	}
	return func() {
		<-heavy_global
		if inbound {
			<-heavy_inbound
		}
		heavy_group_give(g)
		<-c.heavy
	}, true, false
}

func heavy_refusals(limit string) {
	metrics.Set.GetOrCreateCounter(fmt.Sprintf(`p2p_heavy_refusals_total{limit="%s"}`, limit)).Inc()
}

var ErrNoConnection = errors.New("connection not ready")

// heavy wraps a heavy handler with the caps. It runs BEFORE the handler's own `defer handle_connection_panic(c)`, and
// rpc2's request goroutine has no recover, so it must not dereference a nil connection: getc() returns nil until the
// OnConnect callback has attached it, and never attaches it when the node is full (review 2026-10-22: upstream's
// direct call survived this only because the handler's first statement recovers).
func heavy(c *Connection, method string, f func() error) error {
	if c == nil {
		return ErrNoConnection
	}
	release, ok, own := c.acquire_heavy()
	if !ok {
		metrics.Set.GetOrCreateCounter(fmt.Sprintf(`p2p_busy_rejections_total{method="%s"}`, method)).Inc()
		if own { // only this peer's own excess is its fault; a full global pool is everyone's load
			c.penalize("busy")
		}
		return ErrBusy
	}
	defer release()
	return f()
}

// ---- r35 (B351, P2P-09): per-connection concurrency of the light handlers ------------------------------------------
//
// rpc2 runs every request on its own goroutine with no limit, and NotifyINV, NotifyMiniBlock, Ping and Handshake were
// called directly (only the four heavy handlers had a cap). A NotifyINV handler calls GetObject back synchronously
// (up to 30 s) and a NotifyMiniBlock handler runs VerifyMiniblockPoW, so one peer could keep hundreds of them in
// flight before its first failed callback closed the connection. Each now has a per-connection cap; beyond it the
// request is answered ErrBusy at once (counted, not scored: an honest burst must never cost score).
// The caps sit far above honest concurrency. NotifyINV: broadcast_Block_Coded sends ~49 chunk INVs per block (16+32
// chunks, BW_FACTOR 1) and broadcast_Chunk relays up to 48 more, all to one peer when it is our only peer, and two
// blocks can share a height, so an honest burst per connection is ~200 at most; NotifyMiniBlock: one per miniblock
// relay; Ping: one per 10 s (10 s timeout); Handshake: one per connection.
type light_kind int

const (
	LIGHT_NOTIFY_INV light_kind = iota
	LIGHT_NOTIFY_MINIBLOCK
	LIGHT_PING
	LIGHT_HANDSHAKE
	light_kinds
)

var LIGHT_CAPS = [light_kinds]int32{256, 32, 8, 4}
var light_methods = [light_kinds]string{"Peer.NotifyINV", "Peer.NotifyMiniBlock", "Peer.Ping", "Peer.Handshake"}

// light runs f under this connection's cap for kind k. A nil connection (getc before OnConnect attached it) calls f
// unchanged, as the direct call did (the handler's own recover handles it).
func light(c *Connection, k light_kind, f func() error) error {
	if c == nil {
		return f()
	}
	if c.light[k].Add(1) > LIGHT_CAPS[k] {
		c.light[k].Add(-1)
		metrics.Set.GetOrCreateCounter(fmt.Sprintf(`p2p_busy_rejections_total{method="%s"}`, light_methods[k])).Inc()
		return ErrBusy
	}
	defer c.light[k].Add(-1)
	return f()
}
