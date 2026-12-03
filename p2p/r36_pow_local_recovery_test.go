package p2p

// r36 B363: a PoW refusal that coincided with a local AstroBWTv3 recovered panic is verified once more and, if it
// stands under another recovery, the sending peer is not penalised. r36 B303: the real ERROR path of an ordinary
// invalid PoW prints no address.

import (
	"net"
	"os"
	"strings"
	"testing"

	"github.com/go-logr/logr"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/blockchain"
	"github.com/deroproject/derohe/errormsg"
	"github.com/deroproject/derohe/metrics"
)

// r36_fake_panics replaces the recovery counter; bump() is a recovery during the next verdict.
func r36_fake_panics(t *testing.T) (bump func()) {
	var n uint64
	old := pow_recovered_panics
	pow_recovered_panics = func() uint64 { return n }
	t.Cleanup(func() { pow_recovered_panics = old })
	return func() { n++ }
}

func r36_penalty_events(reason string) uint64 {
	return metrics.Set.GetOrCreateCounter(`p2p_penalty_events_total{reason="` + reason + `"}`).Get()
}

func TestR36PowRecheckUnit(t *testing.T) {
	bump := r36_fake_panics(t)
	l0, u0 := p2p_pow_local_recovery.Get(), p2p_pow_local_recovery_unpenalised.Get()
	runs := 0
	// refused, no recovery: an ordinary invalid PoW, one run
	if pow_guarded(func() bool { runs++; return true }) || runs != 1 {
		t.Fatalf("plain refusal: runs %d", runs)
	}
	// accepted under a recovery: nothing to excuse
	runs = 0
	if pow_guarded(func() bool { runs++; bump(); return false }) || runs != 1 {
		t.Fatalf("accepted: runs %d", runs)
	}
	// refused under a recovery, the retry accepts
	runs = 0
	if pow_guarded(func() bool {
		runs++
		if runs == 1 {
			bump()
			return true
		}
		return false
	}) || runs != 2 {
		t.Fatalf("retry accepted: runs %d", runs)
	}
	// refused under a recovery, the retry refuses with no recovery: the peer's
	runs = 0
	if pow_guarded(func() bool {
		runs++
		if runs == 1 {
			bump()
		}
		return true
	}) || runs != 2 {
		t.Fatalf("retry refused clean: runs %d", runs)
	}
	// refused under a recovery twice: ours
	runs = 0
	if !pow_guarded(func() bool { runs++; bump(); return true }) || runs != 2 {
		t.Fatalf("both under recovery: runs %d", runs)
	}
	if d := p2p_pow_local_recovery.Get() - l0; d != 3 {
		t.Fatalf("p2p_pow_local_recovery_total moved %d, want 3", d)
	}
	if d := p2p_pow_local_recovery_unpenalised.Get() - u0; d != 1 {
		t.Fatalf("p2p_pow_local_recovery_unpenalised_total moved %d, want 1", d)
	}
}

// the block notification path (processChunkedBlock) with a planted refusal
func TestR36PowLocalRecoveryBlockNotScored(t *testing.T) {
	r25_reset(t)
	ch := r26_sim_chain(t, 3)
	miner := r25_genesis_miner(t)
	tmpl, _, err := ch.Create_new_miner_block(miner)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.Bl.Tx_hashes = nil
	req := Objects{CBlocks: []Complete_Block{{Block: tmpl.Bl.Serialize()}}}
	bump := r36_fake_panics(t)
	old_add := block_add_hf3
	t.Cleanup(func() { block_add_hf3 = old_add })
	calls := 0
	refuse := func(recover bool) func(*blockchain.Blockchain, *block.Complete_Block) (error, bool) {
		return func(*blockchain.Blockchain, *block.Complete_Block) (error, bool) {
			calls++
			if recover {
				bump()
			}
			return errormsg.ErrInvalidPoW, false
		}
	}

	// ours: both verdicts under a recovery -> refused, not scored, not disconnected, no ERROR line
	s := new_r36_sink()
	ip := "192.0.2.41"
	c := &Connection{Peer_ID: 0x3601, Addr: &net.UDPAddr{IP: net.ParseIP(ip), Port: 11011}}
	c.logger = conn_logger(logr.New(s).WithName("P2P"), "incoming", c.Addr)
	block_add_hf3 = refuse(true)
	p0 := r36_penalty_events("invalid_pow")
	if err := c.processChunkedBlock(req, 0, 0); err != errormsg.ErrInvalidPoW {
		t.Fatalf("err %v", err)
	}
	if calls != 2 || r36_penalty_events("invalid_pow") != p0 || c.exited.Load() != 0 {
		t.Fatalf("local recovery: calls %d, penalty events +%d, exited %d", calls, r36_penalty_events("invalid_pow")-p0, c.exited.Load())
	}
	for _, l := range s.all() {
		if l.err {
			t.Fatalf("ERROR printed for our own recovery: %+v", l)
		}
	}

	// the peer's: no recovery -> scored and disconnected as before; the ERROR line names no address (B303)
	s2 := new_r36_sink()
	ip2 := "192.0.2.42"
	c2 := &Connection{Peer_ID: 0x3602, Addr: &net.UDPAddr{IP: net.ParseIP(ip2), Port: 11011}}
	c2.logger = conn_logger(logr.New(s2).WithName("P2P"), "incoming", c2.Addr)
	defer UnBan_Address(ip2)
	calls = 0
	block_add_hf3 = refuse(false)
	p0 = r36_penalty_events("invalid_pow")
	if err := c2.processChunkedBlock(req, 0, 0); err != errormsg.ErrInvalidPoW {
		t.Fatalf("err %v", err)
	}
	if calls != 1 || r36_penalty_events("invalid_pow") != p0+1 || c2.exited.Load() != 1 {
		t.Fatalf("invalid PoW: calls %d, penalty events +%d, exited %d", calls, r36_penalty_events("invalid_pow")-p0, c2.exited.Load())
	}
	errs := 0
	for _, l := range s2.all() {
		if l.err {
			errs++
			if !strings.Contains(l.msg, "This peer should be banned and terminated") || r36_shows(l, ip2) || !r36_pseudo_rx.MatchString(l.name) {
				t.Fatalf("ERROR line %+v", l)
			}
		} else if r36_shows(l, ip2) && l.level < 3 { // B303: an address only at V(3) and above
			t.Fatalf("address on a line below V(3): %+v", l)
		}
	}
	if errs != 1 {
		t.Fatalf("%d ERROR lines, want 1", errs)
	}
}

// the miniblock notification path with a planted refusal
func TestR36PowLocalRecoveryMiniblockNotScored(t *testing.T) {
	r25_reset(t)
	ch := r26_sim_chain(t, 4)
	miner := r25_genesis_miner(t)
	tmpl, _, err := ch.Create_new_miner_block(miner)
	if err != nil {
		t.Fatal(err)
	}
	mbl := blockchain.ConvertBlockToMiniblock(*tmpl.Bl, miner)
	req := Objects{MiniBlocks: [][]byte{mbl.Serialize()}}
	bump := r36_fake_panics(t)
	old := verify_miniblock_pow
	t.Cleanup(func() { verify_miniblock_pow = old })
	calls := 0
	ip := "192.0.2.43"
	defer UnBan_Address(ip)
	for _, c := range []struct {
		recover bool
		scored  uint64
	}{{true, 0}, {false, 1}} {
		calls = 0
		verify_miniblock_pow = func(*block.Block, block.MiniBlock) bool {
			calls++
			if c.recover {
				bump()
			}
			return false
		}
		conn := &Connection{Peer_ID: 0x3603, logger: logr.Discard(), Addr: &net.UDPAddr{IP: net.ParseIP(ip), Port: 11011}}
		p0 := r36_penalty_events("invalid_pow_miniblock")
		if err := conn.NotifyMiniBlock(req, &Dummy{}); err != errormsg.ErrInvalidPoW {
			t.Fatalf("recover %v: err %v", c.recover, err)
		}
		want_calls := 1
		if c.recover {
			want_calls = 2
		}
		if calls != want_calls || r36_penalty_events("invalid_pow_miniblock")-p0 != c.scored {
			t.Fatalf("recover %v: calls %d, penalty events +%d", c.recover, calls, r36_penalty_events("invalid_pow_miniblock")-p0)
		}
	}
	// a recovery in the first verdict only, the retry accepts: the miniblock goes on to insertion as usual
	calls = 0
	verify_miniblock_pow = func(*block.Block, block.MiniBlock) bool {
		calls++
		if calls == 1 {
			bump()
			return false
		}
		return true
	}
	conn := &Connection{Peer_ID: 0x3604, logger: logr.Discard(), Addr: &net.UDPAddr{IP: net.ParseIP("192.0.2.44"), Port: 11011}}
	if err := conn.NotifyMiniBlock(req, &Dummy{}); err == errormsg.ErrInvalidPoW || calls != 2 {
		t.Fatalf("retry accepted: err %v calls %d", err, calls)
	}
}

// The sync path (process_object_response_run) calls Add_Complete_Block_HF3 directly (its exact call text is pinned by
// the r24 prewarm tests), so the guard there is checked by source order: the snapshot before the add, pow_recheck
// after it, and the local_pow exit before the invalid_pow penalty.
func TestR36PowGuardWiredOnSyncPath(t *testing.T) {
	b, err := os.ReadFile("chain_sync.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	snap := strings.Index(s, "pow_before := pow_recovered_panics()")
	add := strings.Index(s, "err, ok := func() (error, bool) { defer overlap.finish(); return Add_Complete_Block_HF3(chain, &cbl) }()")
	recheck := strings.Index(s, "local_pow := pow_recheck(pow_before, !ok && err == errormsg.ErrInvalidPoW, func() bool {")
	exit := strings.Index(s, "if !ok && err == errormsg.ErrInvalidPoW && local_pow {")
	pen := strings.Index(s, `connection.penalize("invalid_pow")`)
	if !(snap >= 0 && snap < add && add < recheck && recheck < exit && exit < pen) {
		t.Fatalf("sync-path guard order: snapshot %d add %d recheck %d local exit %d penalty %d", snap, add, recheck, exit, pen)
	}
	if body := s[exit:pen]; strings.Contains(body, "penalize") || strings.Contains(body, "exit()") {
		t.Fatal("the local-recovery branch penalises or disconnects")
	}
}
