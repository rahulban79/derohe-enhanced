package p2p

import (
	"strings"
	"testing"
)

// R36 GT-B155: unban of a SUBNET names the wider subnet that covers it. Before r36 ban_covering_keys_locked parsed
// only a plain IP, so unbanning 203.0.113.0/26 inside a banned 203.0.113.0/24 said "not found" (nothing named), and
// unbanning an exact /26 key under the /24 printed plain success while the /24 still refused every host of it.
func TestR36UnbanSubnetNamesCoveringCIDR(t *testing.T) {
	r27_reset_bans(t)
	r35_nonbanlist(t, nil)
	Ban_Address_Reason("203.0.113.0/24", 600, BAN_SOURCE_OPERATOR, "r36")
	removed, still, err := UnBan_Address_Key("203.0.113.0/26")
	if err == nil || removed != "" || len(still) != 1 || still[0] != "203.0.113.0/24" || !strings.Contains(err.Error(), "203.0.113.0/24") {
		t.Fatalf("unban of a /26 inside a banned /24: removed %q still %v err %v", removed, still, err)
	}
	// an exact /26 key under the /24: removed, and the /24 reported as still covering it
	Ban_Address_Reason("203.0.113.0/26", 600, BAN_SOURCE_OPERATOR, "r36")
	removed, still, err = UnBan_Address_Key("203.0.113.0/26")
	if err != nil || removed != "203.0.113.0/26" || len(still) != 1 || still[0] != "203.0.113.0/24" {
		t.Fatalf("exact /26 under a /24: removed %q still %v err %v", removed, still, err)
	}
	// a narrower banned subnet does not cover a wider one; the wider one itself is removed cleanly
	Ban_Address_Reason("203.0.113.0/28", 600, BAN_SOURCE_OPERATOR, "r36")
	removed, still, err = UnBan_Address_Key("203.0.113.0/24")
	if err != nil || removed != "203.0.113.0/24" || len(still) != 0 {
		t.Fatalf("unban of the /24 with a /28 inside: removed %q still %v err %v", removed, still, err)
	}
	if !IsAddressInBanList("203.0.113.3") {
		t.Fatal("the /28 ban was lost")
	}
	// a plain IP under a subnet: unchanged r35 behaviour
	if _, still, err = UnBan_Address_Key("203.0.113.3"); err == nil || len(still) != 1 || still[0] != "203.0.113.0/28" {
		t.Fatalf("IP under the /28: still %v err %v", still, err)
	}
}
