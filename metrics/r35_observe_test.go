package metrics

// r35 (dero-rft §7 B364; R35-P12): a failed disk measurement is ABSENT (not 0) and counted; a non-2xx push reply is
// http_error, not ok.

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestR35FreeDiskAbsentOnStatfsError(t *testing.T) {
	e0 := disk_usage_errors.Get()
	var b bytes.Buffer
	write_free_disk(&b, NewDiskUsage("/nonexistent-r35/no/such/volume"))
	if strings.Contains(b.String(), "free_disk_space_bytes") || disk_usage_errors.Get() != e0+1 {
		t.Fatalf("failed Statfs: wrote %q, errors %d->%d", b.String(), e0, disk_usage_errors.Get())
	}
	b.Reset()
	du := NewDiskUsage(t.TempDir())
	if du.Err() != nil {
		t.Fatal(du.Err())
	}
	write_free_disk(&b, du)
	if !strings.HasPrefix(b.String(), "free_disk_space_bytes ") || disk_usage_errors.Get() != e0+1 {
		t.Fatalf("good Statfs: wrote %q", b.String())
	}
}

func TestR35DumpPostCountsHTTPErrors(t *testing.T) {
	ok0, he0, e0 := dump_posts_ok.Get(), dump_posts_http_err.Get(), dump_posts_err.Get()
	reply := func(code int) *http.Response {
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(""))}
	}
	count_dump_post(reply(500), nil)
	count_dump_post(reply(404), nil)
	count_dump_post(reply(204), nil)
	count_dump_post(nil, io.ErrUnexpectedEOF)
	if d := [3]uint64{dump_posts_ok.Get() - ok0, dump_posts_http_err.Get() - he0, dump_posts_err.Get() - e0}; d != [3]uint64{1, 2, 1} {
		t.Fatalf("ok/http_error/error moved by %v, want [1 2 1]", d)
	}
}
