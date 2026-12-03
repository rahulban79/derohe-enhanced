// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package p2p

import (
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// r36 (CL-STATEROOT): the K-of-N peer state-hash agreement (r36_state_agreement.go).
func TestR36StateAgreement(t *testing.T) {
	ours, other := crypto.Hash{1}, crypto.Hash{2}
	at := func(topo int64, h crypto.Hash) peer_state { return peer_state{topo, h} }
	cases := []struct {
		name            string
		peers           []peer_state
		agree, disagree int
		minority        bool
	}{
		{"all agree", []peer_state{at(100, ours), at(100, ours), at(100, ours)}, 3, 0, false},
		{"one liar", []peer_state{at(100, ours), at(100, other)}, 1, 1, false},
		{"lone disagreeing peer, none agree", []peer_state{at(100, other)}, 0, 1, false},
		{"bootstrapped from a lying snapshot", []peer_state{at(100, other), at(100, other), at(100, ours)}, 1, 2, true},
		{"other heights and zero hashes not compared", []peer_state{at(99, other), at(101, other), at(100, crypto.Hash{}), at(100, other), at(100, other)}, 0, 2, true},
		{"tie is not a minority", []peer_state{at(100, other), at(100, other), at(100, ours), at(100, ours)}, 2, 2, false},
	}
	for _, c := range cases {
		a, d, m := state_agreement(100, ours, c.peers)
		if a != c.agree || d != c.disagree || m != c.minority {
			t.Errorf("%s: agree %d disagree %d minority %v, want %d %d %v", c.name, a, d, m, c.agree, c.disagree, c.minority)
		}
	}
	if _, _, m := state_agreement(100, crypto.Hash{}, []peer_state{at(100, other), at(100, other)}); m {
		t.Error("a node that cannot read its own state hash must not report a minority")
	}
	// wired: the check runs on the p2p cron
	src, err := os.ReadFile("controller.go")
	if err != nil || !strings.Contains(string(src), `globals.Cron.AddFunc("@every 60s", state_agreement_check)`) {
		t.Fatalf("state_agreement_check is not scheduled in controller.go (%v)", err)
	}
}
