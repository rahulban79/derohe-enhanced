package main

import (
	"encoding/binary"
	"testing"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/cmd/dero-miner/gsplit"
)

// R36 GT-B181: --game-tag combines with --gpu. Both GPU modes ready their work blob like the CPU loop (miner.go):
// the 12 random bytes at MINIBLOCK_SIZE-12, the mode marker in the last byte, then the 8-byte tag over bytes 32..39.
// Before GT-B181 the GPU's random copy overwrote bytes 36..39 and the tag was never applied, so a GPU-found
// miniblock would have carried half a tag (no pool credit) and the miner refused --game-tag with --gpu.
func TestR36GPUGameTag(t *testing.T) {
	tag := [8]byte{0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18}
	rb := [12]byte{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9}
	blob := make([]byte, block.MINIBLOCK_SIZE)
	for i := range blob {
		blob[i] = byte(i + 1)
	}
	blob[0] = 0x41

	check := func(mode string, w [block.MINIBLOCK_SIZE]byte, marker byte, tagged bool) {
		t.Helper()
		// the GPU varies only the nonce at MINIBLOCK_SIZE-5 (gpu_worker.go nonce_off, gsplit.NonceOff)
		binary.BigEndian.PutUint32(w[gsplit.NonceOff:], 0xcafebabe)
		var mb block.MiniBlock
		if err := mb.Deserialize(w[:]); err != nil {
			t.Fatalf("%s: deserialize: %v", mode, err)
		}
		if tagged {
			if mb.Flags != 0xa1b2c3d4 || mb.Nonce[0] != 0xe5f60718 {
				t.Fatalf("%s: tag lost: Flags %x Nonce[0] %x, want a1b2c3d4 e5f60718", mode, mb.Flags, mb.Nonce[0])
			}
		} else if w[36] != 9 || w[39] != 9 || w[32] != blob[32] {
			t.Fatalf("%s: untagged blob changed: %x", mode, w)
		}
		if w[block.MINIBLOCK_SIZE-1] != marker || w[40] != 9 || w[0] != 0x41 || w[31] != blob[31] {
			t.Fatalf("%s: marker/random/header bytes wrong: %x", mode, w)
		}
	}

	for _, tagged := range []bool{false, true} {
		game_tag_set, game_tag = tagged, [8]byte{}
		if tagged {
			game_tag = tag
		}
		// full mode (gpu_worker.go)
		var full [block.MINIBLOCK_SIZE]byte
		copy(full[:], blob)
		gpu_prepare_work(&full, &rb)
		check("full", full, 0xff, tagged)
		// split mode (gpu_split.go split_next)
		setJob(t, 10, blob, "1000")
		sw, ok := split_next(&rb)
		if !ok {
			t.Fatal("split_next: no work")
		}
		check("split", sw.Blob, split_marker, tagged)
	}
	game_tag_set, game_tag = false, [8]byte{}
}
