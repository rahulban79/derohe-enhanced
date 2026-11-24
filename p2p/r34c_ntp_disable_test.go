package p2p

// r34c GT-B55 (INF-H11 residual): DERO_NTP_DISABLE=1 stops the NTP queries on testnet/simulator only.

import "testing"

func TestR34cNTPDisableOnlyOffMainnet(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == ENV_NTP_DISABLE {
				return v
			}
			return ""
		}
	}
	for _, c := range []struct {
		mainnet bool
		v       string
		want    bool
	}{
		{false, "1", true},
		{true, "1", false}, // mainnet ignores the switch
		{false, "", false},
		{false, "0", false},
		{false, "yes", false},
		{true, "", false},
	} {
		if got := ntp_disabled(c.mainnet, env(c.v)); got != c.want {
			t.Fatalf("mainnet=%v %s=%q -> %v, want %v", c.mainnet, ENV_NTP_DISABLE, c.v, got, c.want)
		}
	}
}
