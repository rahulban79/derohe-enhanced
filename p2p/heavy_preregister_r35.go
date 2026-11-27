// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
package p2p

// r35 (dero-rft §7 B351/B152, observability only; the file name sorts after call.go so metric_registry.mine_source
// keeps call.go's heavy_refusals as the declaring site): p2p_heavy_refusals_total{limit} is created by its first
// refusal, so a node that never refused a heavy request showed no family at all and TestR29LazyFamiliesOnAFreshPage
// (every in_scrape=false family on a fresh page) failed. The three limits heavy_refusals is called with
// (call.go: netgroup, inbound_share, global) are created here at start, so "no refusal yet" reads 0, not absent.

import "github.com/deroproject/derohe/metrics"

func init() {
	for _, limit := range []string{"netgroup", "inbound_share", "global"} {
		metrics.Set.GetOrCreateCounter(`p2p_heavy_refusals_total{limit="` + limit + `"}`)
	}
}
