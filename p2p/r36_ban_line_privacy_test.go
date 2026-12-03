package p2p

// R36 (B303 rule; pipeline_20261128T165723 flaky TestR36PowLocalRecoveryBlockNotScored): the ban line and the
// address-block line name no address below V(3). Deterministic: one peer is penalised until it is banned.

import (
	"net"
	"testing"

	"github.com/go-logr/logr"
)

func TestR36BanLineNoAddressBelowV3(t *testing.T) {
	reset_penalties()
	defer reset_penalties()
	ip := "192.0.2.77"
	defer UnBan_Address(ip)
	s := new_r36_sink()
	c := &Connection{Peer_ID: 0x3677, Addr: &net.UDPAddr{IP: net.ParseIP(ip), Port: 11011}}
	c.logger = conn_logger(logr.New(s).WithName("P2P"), "incoming", c.Addr)
	banned := false
	for i := 0; i < 64 && !banned; i++ {
		c.penalize("invalid_pow")
		for _, l := range s.all() {
			if l.msg == "peer banned for misbehaviour" {
				banned = true
			}
		}
	}
	if !banned {
		t.Fatal("the peer was never banned: the ban line was not exercised")
	}
	seen3 := false
	for _, l := range s.all() {
		if r36_shows(l, ip) {
			if l.level < 3 {
				t.Fatalf("address on a line below V(3): %+v", l)
			}
			if l.msg == "banned address" {
				seen3 = true
			}
		}
	}
	if !seen3 {
		t.Fatal("the banned address is on no V(3) line (an operator can no longer see which address was banned)")
	}
}
