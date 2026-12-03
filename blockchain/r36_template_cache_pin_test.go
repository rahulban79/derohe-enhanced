package blockchain

// R36 B45 (GWO24-4, PO25-3): test-only PIN of the 100 ms block-template cache (miner_block.go
// Create_new_block_template_mining). The cache is keyed on the template's timestamp (+100 ms) and the chain height
// only: a normal miniblock that reaches the pool inside those 100 ms is not in the template handed out until the
// cache expires (the "dead getwork window", ESTIMATE ~0.05 % of hashing time, PO25-3). Keying it on the pool's
// miniblock count would close the window, but blockchain/ is guarded and the gain is below noise: decision (R36) keep
// the upstream key. This test fails if the key changes (planted mutation gm-r36-b45-count-keyed-cache).

import (
	"testing"
	"time"

	"github.com/deroproject/derohe/block"
)

func TestR36TemplateCacheIgnoresPoolFor100ms(t *testing.T) {
	c := r35_istart(t)
	for i := 0; i < 2; i++ {
		if err, ok := c.mine(t); err != nil || !ok {
			t.Fatalf("premise: block %d: %v", i, err)
		}
	}
	cache_block_mutex.Lock()
	cache_block = block.Block{} // a fresh cache for this chain
	cache_block_mutex.Unlock()

	for attempt := 0; attempt < 5; attempt++ {
		start := time.Now()
		bl1, mbl, _, _, err := c.chain.Create_new_block_template_mining(c.miner)
		if err != nil {
			t.Fatalf("template: %s", err)
		}
		if len(bl1.MiniBlocks) != 0 {
			t.Fatalf("premise: an empty pool gives a template with no miniblocks, got %d", len(bl1.MiniBlocks))
		}
		// a normal miniblock for the next height reaches the pool
		mbl.Nonce[0] ^= uint32(attempt + 1)
		if e2, ok := c.chain.MiniBlocks.InsertMiniBlock(mbl); e2 != nil || !ok {
			t.Fatalf("premise: insert a miniblock into the pool: %v", e2)
		}
		bl2, _, _, _, err := c.chain.Create_new_block_template_mining(c.miner)
		if err != nil {
			t.Fatalf("template: %s", err)
		}
		if time.Since(start) >= 80*time.Millisecond { // too slow to be inside the 100 ms window: retry
			c.chain.MiniBlocks.PurgeHeight(0xffffffffffffff)
			time.Sleep(150 * time.Millisecond)
			continue
		}
		if fresh, _, e2 := c.chain.Create_new_miner_block(c.miner); e2 != nil || len(fresh.Bl.MiniBlocks) != 1 {
			t.Fatalf("premise: an uncached template carries the pooled miniblock (%v)", e2)
		}
		if bl2.Timestamp != bl1.Timestamp || len(bl2.MiniBlocks) != 0 {
			t.Fatalf("inside 100 ms the cached template must be returned unchanged (timestamp %d vs %d, miniblocks %d)",
				bl2.Timestamp, bl1.Timestamp, len(bl2.MiniBlocks))
		}
		time.Sleep(120 * time.Millisecond)
		bl3, _, _, _, err := c.chain.Create_new_block_template_mining(c.miner)
		if err != nil {
			t.Fatalf("template: %s", err)
		}
		if bl3.Timestamp == bl1.Timestamp || len(bl3.MiniBlocks) != 1 {
			t.Fatalf("after 100 ms the template must be rebuilt with the pooled miniblock (miniblocks %d)", len(bl3.MiniBlocks))
		}
		t.Logf("cached for %v with a stale miniblock count; rebuilt after the 100 ms window", time.Since(start).Round(time.Millisecond))
		return
	}
	t.Skip("could not stay inside the 100 ms window in 5 attempts (machine too loaded)")
}
