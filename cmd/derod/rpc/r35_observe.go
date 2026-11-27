// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8

package rpc

// r35 (dero-rft §7 B363, GL35-01; observe-only): astrobwt/astrobwtv3 recovers a panic inside AstroBWTv3 and returns
// a random hash that fails the PoW check (pow.go: "return a random falsified hash which will fail the check"),
// counting it in astrobwtv3.RecoveredPanics. On the node that hash is what VerifyMiniblockPoW compares, so a LOCAL
// panic makes a valid block from a peer look like invalid PoW. Nothing exported the count, so the case could not be
// told apart from a real bad block. astrobwt/ and blockchain/ are consensus code and stay unchanged: this file only
// READS the counter, as /metrics pow_hash_recovered_panics_total and GetSyncInfo's field of the same name.

import (
	"fmt"
	"io"
	"sync/atomic"

	"github.com/deroproject/derohe/astrobwt/astrobwtv3"
	"github.com/deroproject/derohe/metrics"
)

// POW_RECOVERED_PANICS is the /metrics family written from astrobwtv3.RecoveredPanics.
const POW_RECOVERED_PANICS = "pow_hash_recovered_panics_total"

func pow_recovered_panics() uint64 { return atomic.LoadUint64(&astrobwtv3.RecoveredPanics) }

func write_pow_recovered(w io.Writer) {
	fmt.Fprintf(w, "%s %d\n", POW_RECOVERED_PANICS, pow_recovered_panics())
}

func init() { metrics.Set.RegisterMetricsWriter(write_pow_recovered) }
