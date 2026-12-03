// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package rpc

import (
	"testing"

	"github.com/deroproject/derohe/glue/emission"
)

// r36 (rft B33): an ok_sc_partial height (an SC payout stopped part-way, glue/emission) is a verified height of the
// live auditor's segment, like ok_sc, not an excused one like sc_unexplained.
func TestR36EmissionPartialVerified(t *testing.T) {
	f, a := install_emission_fake(t, 1000)
	f.verdict[f.blids[995]] = emission.VerdictOKSCPartial
	a.step()
	if r := a.snapshot(); r.UnverifiedHeights != 0 || !r.EmissionConsistent || r.Alerts != 0 {
		t.Fatalf("an ok_sc_partial height must be verified: unverified %d consistent %v alerts %d", r.UnverifiedHeights, r.EmissionConsistent, r.Alerts)
	}
}
