package main

// R36 GT-B155: a store pruned above HF3 reports UNKNOWN_PRUNED; it stays UNHEALTHY without evidence (strict, D-GT-77)
// and is healthy only when --fork-ref establishes the v3 side: pruned above HF3, the reference on v3, the same block
// at prunedheight + FORK_REF_SETTLE.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const pruned_sync = `{"status":"synced","reason":"ok","height":7950000,"topoheight":7950000,"tip_age_seconds":9.5,"lag_blocks":0,"peers_incoming":0,"peers_outgoing":6,"version":"3.6.0","chain_fingerprint":"unknown (no block stored at HF3 height)"}`

// node_srv answers GetSyncInfo/GetInfo and GetBlockHeaderByTopoHeight with hash for the asked topoheight; asked
// records the topoheights asked.
func node_srv(t *testing.T, sync string, pruned int64, hash string, asked *[]int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Method string
			Params struct {
				Topoheight int64 `json:"topoheight"`
			} `json:"params"`
		}
		json.Unmarshal(b, &req)
		var res string
		switch req.Method {
		case "DERO.GetSyncInfo":
			res = sync
		case "DERO.GetInfo":
			res = `{"height":7950000,"topoheight":7950000,"prunedheight":` + itoa(pruned) + `}`
		case "DERO.GetBlockHeaderByTopoHeight":
			if asked != nil {
				*asked = append(*asked, req.Params.Topoheight)
			}
			res = `{"block_header":{"hash":"` + hash + `"}}`
		default:
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no such method"}}`)
			return
		}
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":`+res+`}`)
	}))
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

const blk = "e454090e00000000000000000000000000000000000000000000000000000001"

func TestR36UnknownPrunedTaggedAndStrict(t *testing.T) {
	n := node_srv(t, pruned_sync, 7_930_057, blk, nil)
	defer n.Close()
	rc, out := check_run(t, n)
	if rc != 1 || !strings.Contains(out, "tags=UNKNOWN_PRUNED") || !strings.Contains(out, "--fork-ref") {
		t.Fatalf("pruned node without --fork-ref: rc %d %q", rc, out)
	}
}

func TestR36ForkRefEstablishesV3(t *testing.T) {
	var asked []int64
	n := node_srv(t, pruned_sync, 7_930_057, blk, &asked)
	defer n.Close()
	ref := node_srv(t, synced, 0, blk, &asked) // the reference: fingerprint v3
	defer ref.Close()
	rc, out := check_run(t, n, "-fork-ref="+ref.URL+"/json_rpc", "-json")
	var r Report
	if err := json.Unmarshal([]byte(out), &r); err != nil || rc != 0 || !r.Healthy {
		t.Fatalf("fork-ref agreeing: rc %d %v %s", rc, err, out)
	}
	if strings.Join(r.Tags, ",") != "UNKNOWN_PRUNED,V3_BY_FORK_REF" || r.ForkRef == nil || r.ForkRef.Hash12 != blk[:12] {
		t.Fatalf("tags %v fork_ref %+v", r.Tags, r.ForkRef)
	}
	if len(asked) != 2 || asked[0] != 7_930_057+FORK_REF_SETTLE || asked[1] != asked[0] {
		t.Fatalf("headers asked at %v, want both at prunedheight + %d", asked, FORK_REF_SETTLE)
	}
	if strings.Contains(out, blk) {
		t.Fatal("a full block hash was printed (12-hex prefixes only)")
	}
}

func TestR36ForkRefRefusals(t *testing.T) {
	other := "54219c5000000000000000000000000000000000000000000000000000000002"
	for name, c := range map[string]struct {
		pruned  int64
		refsync string
		refblk  string
		want    string
	}{
		"different block":  {7_930_057, synced, other, "same block at 7930065: false"},
		"reference not v3": {7_930_057, strings.Replace(synced, `"v3 (upgraded`, `"v2-remnant (`, 1), blk, "reference fingerprint"},
		"pruned below HF3": {7_000_000, synced, blk, "prunedheight 7000000"},
	} {
		n := node_srv(t, pruned_sync, c.pruned, blk, nil)
		ref := node_srv(t, c.refsync, 0, c.refblk, nil)
		rc, out := check_run(t, n, "-fork-ref="+ref.URL+"/json_rpc")
		n.Close()
		ref.Close()
		if rc != 1 || !strings.Contains(out, "not established by --fork-ref") || !strings.Contains(out, c.want) || strings.Contains(out, "V3_BY_FORK_REF") {
			t.Errorf("%s: rc %d %q", name, rc, out)
		}
	}
	// a reference that cannot be read is a problem, never agreement
	n := node_srv(t, pruned_sync, 7_930_057, blk, nil)
	defer n.Close()
	dead := node_srv(t, synced, 0, blk, nil)
	url := dead.URL
	dead.Close()
	if rc, out := check_run(t, n, "-fork-ref="+url+"/json_rpc", "-timeout=1s"); rc != 1 || !strings.Contains(out, "reference GetSyncInfo") {
		t.Fatalf("dead reference: rc %d %q", rc, out)
	}
	// v2-remnant stays a v2 problem whatever --fork-ref says
	v2 := node_srv(t, strings.Replace(synced, `"v3 (upgraded`, `"v2-remnant (`, 1), 7_930_057, blk, nil)
	defer v2.Close()
	ref := node_srv(t, synced, 0, blk, nil)
	defer ref.Close()
	if rc, out := check_run(t, v2, "-fork-ref="+ref.URL+"/json_rpc"); rc != 1 || !strings.Contains(out, "not the v3") {
		t.Fatalf("v2 with fork-ref: rc %d %q", rc, out)
	}
}
