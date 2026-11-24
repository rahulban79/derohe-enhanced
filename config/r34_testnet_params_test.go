package config

// r34 W34-11 (CRIT-11, GT-B2): pins the network facts the isolated testnet (testnet/, cmd/derod/testnet_r34.go)
// relies on. Tests only: config/ is consensus-guarded.
//
//   TestR34TestnetPortsPinned   testnet ports; the testnet getwork default IS the mainnet one (10100), the premise of
//                               derod's start-up warning and of testnet.Plan's explicit binds
//   TestR34SeedNodesPinned      both seed lists by SHA-256 (no literal addresses here) and that no seed is loopback, so
//                               testnet.Check (loopback-only exclusive peers) can never admit a public seed
//   TestR34SCLimitsPinned       the per-call SC bounds the game contracts are written against

import (
	"net"
	"strings"
	"testing"
)

func TestR34TestnetPortsPinned(t *testing.T) {
	got := [3]int{Testnet.GETWORK_Default_Port, Testnet.RPC_Default_Port, Testnet.Wallet_RPC_Default_Port}
	if got != [3]int{10100, 40402, 40403} {
		t.Fatalf("testnet ports %v", got)
	}
	if Testnet.GETWORK_Default_Port != Mainnet.GETWORK_Default_Port {
		t.Fatal("premise changed: testnet getwork default differs from mainnet; cmd/derod/testnet_r34.go's warning can go")
	}
	if Testnet.P2P_Default_Port != 0 || Mainnet.P2P_Default_Port != 0 {
		t.Fatalf("P2P_Default_Port now set (%d/%d): the p2p bind default is no longer a random port", Mainnet.P2P_Default_Port, Testnet.P2P_Default_Port)
	}
	if Mainnet.Network_ID == Testnet.Network_ID {
		t.Fatal("mainnet and testnet share a network id")
	}
}

func TestR34SeedNodesPinned(t *testing.T) {
	for name, c := range map[string]struct {
		list []string
		sha  string
	}{
		"mainnet": {Mainnet_seed_nodes, "9a7e92269a5e71818216608acd22552fd6b942de6d06abcd8cba7d012bc56564"},
		"testnet": {Testnet_seed_nodes, "92eb9a938727de7c6a8386b72e36750e46c3c11c961ce969b3e66da124d3433d"},
	} {
		if got := r27_sha(strings.Join(c.list, ",")); got != c.sha {
			t.Errorf("%s seed list changed: sha %s", name, got)
		}
		for _, s := range c.list {
			h, _, err := net.SplitHostPort(s)
			if err != nil {
				t.Errorf("%s seed %d: not host:port", name, len(h))
				continue
			}
			if ip := net.ParseIP(h); h == "localhost" || (ip != nil && ip.IsLoopback()) {
				t.Errorf("%s has a loopback seed", name)
			}
		}
	}
}

func TestR34SCLimitsPinned(t *testing.T) {
	if MAX_STORAGE_GAS_ATOMIC_UNITS != 20000 {
		t.Fatalf("storage gas per call %d, the contracts assume 20000", MAX_STORAGE_GAS_ATOMIC_UNITS)
	}
	if STARGATE_HE_MAX_TX_SIZE != 300*1024 {
		t.Fatalf("max tx size %d bounds SCDATA (an install's code included)", STARGATE_HE_MAX_TX_SIZE)
	}
}
