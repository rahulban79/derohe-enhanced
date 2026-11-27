package walletapi

import (
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// r35 B302 (verifier fix): the supply bound of the balance search holds for DERO only. A token SC can issue any amount
// of its own token (dvm/simulator.go SanityCheckExternalTransfers: "an SCID can generate it's token infinitely"), so a
// token balance above the DERO supply must still decode; a DERO balance above it stays undecodable (0).
func TestR35TokenBalanceNotSupplyBound(t *testing.T) {
	old_table, saved := Balance_lookup_table, MAX_DECODABLE_BALANCE
	defer func() { Balance_lookup_table, MAX_DECODABLE_BALANCE = old_table, saved }()
	Initialize_LookupTable(1, 1<<16) // sets Balance_lookup_table
	MAX_DECODABLE_BALANCE = uint64(1<<16) * 4000

	w, err := Create_Encrypted_Wallet_From_Recovery_Words_Memory("QWER", r19_seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := w.account.Keys.Public.G1()
	var zero crypto.Hash
	token := crypto.HashHexToHash("bd0d8cd3d0bcfb78ac3e1e0ee4dd1d2e9a1bd7b44fbd6b8c5c2bba53d4f0a0e1")

	v := MAX_DECODABLE_BALANCE*2 + 7 // above the (lowered) DERO supply bound
	if got := w.DecodeEncryptedBalance_SCID(token, elgamalOf(pub, v), 0); got != v {
		t.Fatalf("token balance %d above the DERO supply decoded as %d", v, got)
	}
	if got, err := w.DecodeEncryptedBalance_Checked(token, elgamalOf(pub, v+1), 0); err != nil || got != v+1 {
		t.Fatalf("checked token decode of %d: %d err %v", v+1, got, err)
	}
	if got, err := w.DecodeEncryptedBalance_Checked(zero, elgamalOf(pub, v+2), 0); err == nil || got != 0 {
		t.Fatalf("DERO balance %d above the supply bound: %d err %v, want ErrBalanceUndecodable", v+2, got, err)
	}
	if got := w.DecodeEncryptedBalance_Memory(elgamalOf(pub, v+3), 0); got != 0 {
		t.Fatalf("DERO decode of %d above the supply bound = %d, want 0", v+3, got)
	}
	if got := w.DecodeEncryptedBalance_Memory(elgamalOf(pub, 12345), 0); got != 12345 {
		t.Fatalf("DERO balance below the bound decoded as %d", got)
	}
}
