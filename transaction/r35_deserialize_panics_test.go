package transaction

// R35 B380 (finding CPT35-03): characterization PINS of Transaction.Deserialize's panic paths beyond B309 (:321,
// unknown type). The decoder is consensus code and is not changed; it has no recover of its own, so every caller must
// run it under one (p2p deserialize_tx, glue/txcanon decode, the emission auditor, storecheck). These pins record
// which inputs panic today, so a decoder change is seen, and the r35 caller pins (p2p, glue/txcanon) prove the
// recover each caller relies on.
//
//   registration cut inside C or S  -> slice bounds (buf[:32] before the length check)
//   payload header cut               -> panic(err) after UnmarshalHeaderStatement
//   proof cut by 33 bytes            -> panic(err) after UnmarshalProofs (EOF)
//   proof cut by 1..1000 bytes (most) -> NO error at all: the decoded tx has the same txid (GetHash covers no proof)
//                                       and Serialize() panics or yields other bytes. A torn .tx file therefore can decode and
//                                       hash to its name; only a byte compare of Serialize() finds it (storecheck).
//   ring-length byte >= 64           -> 1<<length is 0 in uint64, passes the > 128 bound, then the proof decode
//                                       divides by bytes-per-key 0 or calls GetPowerof2(0)

import (
	"encoding/binary"
	"strings"
	"testing"
)

// R35PanicInputs returns the named decoder inputs that panic, built from the real mainnet NORMAL body of r31.
func r35PanicInputs(t testing.TB) map[string][]byte {
	body := r31RealBody(t)
	var reg Transaction
	reg.Version, reg.TransactionType = 1, REGISTRATION
	rb := reg.Serialize()
	in := map[string][]byte{
		"registration cut inside C": rb[:len(rb)-64+10],
		"registration cut inside S": rb[:len(rb)-32+10],
	}
	// offset of the first payload's ring-length byte: 4 header uvarints, height uvarint, BLID, asset count uvarint,
	// burn uvarint, SCID, RPC type, RPC payload
	off := 0
	uv := func() {
		_, n := binary.Uvarint(body[off:])
		if n <= 0 {
			t.Fatal("premise: the fixture header decodes")
		}
		off += n
	}
	for i := 0; i < 5; i++ {
		uv()
	}
	off += 32
	uv()
	uv()
	off += 32 + 1 + PAYLOAD_LIMIT
	ring := body[off]
	if 1<<ring < 2 || 1<<ring > 128 {
		t.Fatalf("premise: ring-length byte %d", ring)
	}
	in["payload header cut"] = append([]byte{}, body[:off+2]...)
	in["proof cut"] = append([]byte{}, body[:len(body)-33]...)
	for _, l := range []byte{64, 200, 255} {
		b := append([]byte{}, body...)
		b[off] = l
		in["ring-length byte "+string(rune('0'+l/100))+string(rune('0'+l/10%10))+string(rune('0'+l%10))] = b
		z := append([]byte{}, b...)
		z[off+1] = 0 // bytes per key 0
		in["ring-length byte "+string(rune('0'+l/100))+string(rune('0'+l/10%10))+string(rune('0'+l%10))+" bpp 0"] = z
	}
	return in
}

func r35Panics(buf []byte) (msg string, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			msg, panicked = strings.TrimSpace(strings.Split(strings.TrimSpace(func() string {
				if e, ok := r.(error); ok {
					return e.Error()
				}
				if s, ok := r.(string); ok {
					return s
				}
				return "?"
			}()), "\n")[0]), true
		}
	}()
	var tx Transaction
	tx.Deserialize(buf)
	return "", false
}

func TestR35DeserializePanicPaths(t *testing.T) {
	want := map[string]string{ // the panic text today (first line)
		"registration cut inside C":  "slice bounds out of range",
		"registration cut inside S":  "slice bounds out of range",
		"payload header cut":         "",
		"proof cut":                  "",
		"ring-length byte 064":       "number cannot be less than 0",
		"ring-length byte 200":       "number cannot be less than 0",
		"ring-length byte 255":       "number cannot be less than 0",
		"ring-length byte 064 bpp 0": "integer divide by zero",
		"ring-length byte 200 bpp 0": "integer divide by zero",
		"ring-length byte 255 bpp 0": "integer divide by zero",
	}
	in := r35PanicInputs(t)
	if len(in) != len(want) {
		t.Fatalf("%d inputs, %d expectations", len(in), len(want))
	}
	for name, buf := range in {
		msg, ok := r35Panics(buf)
		if !ok {
			t.Fatalf("%s: Deserialize no longer panics; update this pin and the CPT35-03 disclosure", name)
		}
		if w := want[name]; w != "" && !strings.Contains(msg, w) {
			t.Fatalf("%s: panic %q, want it to contain %q", name, msg, w)
		}
	}
	// the untouched fixture still decodes
	body := r31RealBody(t)
	var tx Transaction
	if err := tx.Deserialize(body); err != nil {
		t.Fatal(err)
	}
	// silent truncation: a body cut inside its proof decodes without error to the same txid, other bytes
	for _, cut := range []int{1, 10, 40, 200, 600, 1000} {
		var c Transaction
		if err := c.Deserialize(body[:len(body)-cut]); err != nil {
			t.Fatalf("cut %d: today a proof cut decodes without error, got %v", cut, err)
		}
		if c.GetHash() != tx.GetHash() {
			t.Fatalf("cut %d: txid changed", cut)
		}
		ser, panicked := func() (b []byte, p bool) {
			defer func() {
				if recover() != nil {
					p = true
				}
			}()
			return c.Serialize(), false
		}()
		if !panicked && string(ser) == string(body[:len(body)-cut]) {
			t.Fatalf("cut %d: the cut body re-serializes to itself", cut)
		}
		t.Logf("cut %d: decodes, same txid, Serialize panics=%v", cut, panicked)
	}
}
