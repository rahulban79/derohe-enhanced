package p2p

// r36 B351: a per-connection budget for announced chunk IDs (NotifyINV Chunk_list), next to the r22 txid budget
// (inv_budget.go). Every chunk ID a peer announces costs a Block_Exists store lookup, an is_chunk_exist lookup and,
// when unknown, an entry in the GetObject we send back; before this only MAX_INV_CHUNKS (128) per message bounded it,
// and nothing bounded how often a peer sent such a message.
//
// Honest load: broadcast_Block splits a block into at most 32 erasure-coded chunks (convert_block_to_chunks(cbl, 16,
// 32)) spread over the connected peers, and a relaying node announces what it received, so one peer announces at most
// a few dozen chunk IDs per block (~18 s), i.e. a few per second. The bucket allows INV_CHUNK_RATE = 32 per second
// sustained with a burst of INV_CHUNK_BURST = 1024 (32 blocks' worth of full chunk sets at once), so honest relay is
// never clipped. IDs beyond the bucket are ignored, never penalised (the other peers announce the same chunks, and
// the full block still arrives by the normal paths); p2p_inv_chunk_throttled_total counts them and must stay 0 on
// honest traffic. Local relay policy: what this node accepts as valid is unchanged, and no wire message changes.

import "time"

import "github.com/deroproject/derohe/metrics"

const INV_CHUNK_RATE = 32    // announced chunk IDs per second per connection ...
const INV_CHUNK_BURST = 1024 // ... with this burst

var inv_chunk_throttled = metrics.Set.NewCounter("p2p_inv_chunk_throttled_total")

// clip_inv_chunks applies c's announced-chunk-ID budget to an INV's chunk list.
func (c *Connection) clip_inv_chunks(list [][32 + 1 + 32]byte, now time.Time) [][32 + 1 + 32]byte {
	if len(list) == 0 {
		return list
	}
	n := c.inv_chunk_budget.take_at(len(list), now, INV_CHUNK_RATE, INV_CHUNK_BURST)
	if n < len(list) {
		inv_chunk_throttled.Add(len(list) - n)
		return list[:n]
	}
	return list
}
