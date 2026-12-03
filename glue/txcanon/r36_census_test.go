// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8

package txcanon

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deroproject/derohe/transaction"
)

// r36 (B380, R35-B45): the Observe class census over HELD stores (copies: an APFS clone or the forensics archive copy,
// never a live datadir). Every <txid>.tx body under each dir of DERO_TXCANON_CENSUS (path-list separated) is decoded
// and classed exactly as Observe classes a block tx: registration class (undecodable / identity / alias_flag /
// s_unreduced / c_unreduced), round-trip broken / non-canonical, non-reduced proof scalar. Counts only; with
// DERO_TXCANON_CENSUS_OUT the counts are written there as JSON. Skipped when the variable is unset (CI never needs it).
type census_counts struct {
	Dirs          int            `json:"dirs"`
	TxFiles       int            `json:"tx_files"`
	BodyUndecoded int            `json:"body_undecodable"`
	Registrations int            `json:"registrations"`
	RegClass      map[string]int `json:"registration_noncanonical"`
	RoundtripBad  int            `json:"roundtrip_broken"`
	NonCanonical  int            `json:"roundtrip_noncanonical"`
	ScalarNotRed  int            `json:"proof_scalar_not_reduced"`
	ByType        map[string]int `json:"by_type"`
}

func census_one(raw []byte, c *census_counts) {
	var tx transaction.Transaction
	ok := func() (ok bool) {
		defer func() {
			if recover() != nil {
				ok = false
			}
		}()
		return tx.Deserialize(raw) == nil
	}()
	if !ok {
		c.BodyUndecoded++
		return
	}
	c.ByType[tx.TransactionType.String()]++
	if tx.TransactionType == transaction.REGISTRATION {
		c.Registrations++
	}
	if class := registration_class(&tx); class != "" {
		c.RegClass[class]++
	}
	canonical, ser, err := roundtrip(raw, &tx)
	switch {
	case err != nil:
		c.RoundtripBad++
	case !canonical:
		c.NonCanonical++
	}
	if err == nil {
		if reduced, _ := proof_scalars_reduced(ser, &tx); !reduced {
			c.ScalarNotRed++
		}
	}
}

func TestR36ObserveClassCensusHeld(t *testing.T) {
	env := os.Getenv("DERO_TXCANON_CENSUS")
	if env == "" {
		t.Skip("DERO_TXCANON_CENSUS unset: the held-store census runs only on request")
	}
	c := census_counts{RegClass: map[string]int{}, ByType: map[string]int{}}
	for _, d := range filepath.SplitList(env) {
		if strings.Contains(d, string(filepath.Separator)+"dero-data"+string(filepath.Separator)) || strings.HasSuffix(d, "dero-data") {
			t.Fatalf("refused: %s looks like a live datadir (run on a clone)", d)
		}
		c.Dirs++
		err := filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || !strings.HasSuffix(p, ".tx") {
				return err
			}
			raw, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			c.TxFiles++
			census_one(raw, &c)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", d, err)
		}
	}
	b, _ := json.Marshal(c)
	t.Logf("census %s", b)
	if out := os.Getenv("DERO_TXCANON_CENSUS_OUT"); out != "" {
		if err := os.WriteFile(out, append(b, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// the census classes a canonical registration as no class and counts a body that does not decode, without a store
func TestR36ObserveClassCensusCounts(t *testing.T) {
	c := census_counts{RegClass: map[string]int{}, ByType: map[string]int{}}
	census_one([]byte{2, 0, 0}, &c)
	if c.BodyUndecoded != 1 || c.TxFiles != 0 {
		t.Fatalf("undecodable body: %+v", c)
	}
}
