package blockchain

import (
	"os"
	"regexp"
	"testing"
)

// r36 B382 (template-registration-cap): the registrations a template takes are counted in sizeoftxs before normal
// txs fill the block (TestR35TemplateRegistrationsCapped checks the cap and that >100 is still valid; the size
// accounting needs ~1 MB of pool txs to observe, so it is pinned on the parsed source of the registration loop).
func TestR36TemplateRegistrationSizeCounted(t *testing.T) {
	b, err := os.ReadFile("miner_block.go")
	if err != nil {
		t.Fatal(err)
	}
	loop := regexp.MustCompile(`(?s)tx_hash_list_sorted := chain\.Regpool\.Regpool_List_TX\(\).*?hf_version := chain\.Get_Current_Version_at_Height\(height\)`).Find(b)
	if loop == nil {
		t.Fatal("registration loop of Create_new_miner_block not found")
	}
	if !regexp.MustCompile(`tx_hash_list_included = append\(tx_hash_list_included, tx_hash_list_sorted\[i\]\)\s*\n\s*sizeoftxs \+= uint64\(len\(tx\.Serialize\(\)\)\)`).Match(loop) {
		t.Fatal("an included registration is not added to sizeoftxs")
	}
	if !regexp.MustCompile(`if len\(tx_hash_list_included\) >= TEMPLATE_MAX_REGISTRATIONS \{[^\n]*\n\s*break`).Match(loop) {
		t.Fatal("the registration loop has no TEMPLATE_MAX_REGISTRATIONS break")
	}
	if TEMPLATE_MAX_REGISTRATIONS != 100 {
		t.Fatalf("cap %d, want 100", TEMPLATE_MAX_REGISTRATIONS)
	}
}
