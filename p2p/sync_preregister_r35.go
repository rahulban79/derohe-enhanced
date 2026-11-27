// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
package p2p

// r35 (dero-rft §7 B152, observability only; the file name sorts after connection_pool.go and sync_pipeline.go so
// metric_registry.mine_source keeps the event sites as the declaring files): live_window graded B152 "INVARIANT BROKEN" on node 1 because
// blockchain_sync_total, p2p_sync_wait_seconds_total and p2p_sync_process_seconds_total were absent from /metrics.
// They are created by their first resync (connection_pool.go blockchain_sync_total.Inc(), sync_pipeline.go the two
// FloatCounter Adds), so a node that has been at the tip since its start shows none of them, while node 2 (one resync)
// shows all three. TestP2PCountersRegisteredEagerly only matched GetOrCreateCounter("p2p_..."): a FloatCounter and a
// non-p2p_ name slipped past it. They are created here at start, so "no resync yet" reads 0, not absent;
// TestR35UnlabelledP2PFamiliesVisibleAtZero keeps every unlabelled counter literal of p2p/*.go visible at start.

import "github.com/deroproject/derohe/metrics"

func init() {
	metrics.Set.GetOrCreateCounter("blockchain_sync_total")
	metrics.Set.GetOrCreateFloatCounter("p2p_sync_wait_seconds_total")
	metrics.Set.GetOrCreateFloatCounter("p2p_sync_process_seconds_total")
}
