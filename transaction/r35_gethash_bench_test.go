package transaction

// R35 B383 (finding BC-12): measurement only. process_transaction (blockchain/transaction_execute.go) evaluates
// tx.GetHash() (SerializeCoreStatement + Keccak) once per ring member per payload for the HF3 table lookup.
// BenchmarkR35GetHash measures one GetHash of the real mainnet NORMAL fixture; the per-tx cost is that times
// payloads x ring size.

import "testing"

func BenchmarkR35GetHash(b *testing.B) {
	var tx Transaction
	if err := tx.Deserialize(r31RealBody(b)); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tx.GetHash()
	}
	b.ReportMetric(float64(tx.Payloads[0].Statement.RingSize), "ring")
	b.ReportMetric(float64(len(tx.Payloads)), "payloads")
}
