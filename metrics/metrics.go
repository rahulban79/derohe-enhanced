// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

// this file is the main metrics handler without any cyclic dependency on any other component

package metrics

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/VictoriaMetrics/metrics"
	"github.com/go-logr/logr"
	"github.com/xtaci/kcp-go/v5"
)

// these are exported by the daemon for various analysis
var Version string //this is later converted to metrics format

// we may need to expose various p2p stats, but currently they can be skipped
// this is measure by when we first see and when we see it again from a different peer
var Propagation_Block = metrics.NewHistogram(`block_propagation_duration_histogram_seconds`)
var Propagation_Transaction = metrics.NewHistogram(`transaction_propagation_duration_histogram_seconds`)
var Propagation_Chunk = metrics.NewHistogram(`chunk_propagation_duration_histogram_seconds`)

var startTime = time.Now()

var Set = metrics.NewSet() //all metrics are stored here

// this is used if an agent wants to scrap
// r28: with the registry's HELP/TYPE lines (registry_r28.go; DERO_METRICS_METADATA=0 writes the r27 text)
func WritePrometheus(w http.ResponseWriter, req *http.Request) {
	var buf bytes.Buffer
	writePrometheusMetrics(&buf)
	WriteAnnotated(w, buf.Bytes())
}

// WriteProcessMetrics writes the Go runtime (go_*) and process_* metrics only. r21: dero-miner exported neither, so
// its 5.9 GB resident size, goroutines and descriptors had no history; it now calls this from its own /metrics.
func WriteProcessMetrics(w io.Writer) {
	metrics.WriteProcessMetrics(w) // go_* everywhere; process_* on Linux/Windows
	metrics.WriteFDMetrics(w)      // process_open_fds/max_fds on Linux
	write_os_process_metrics(w)    // process_* on darwin
}

func writePrometheusMetrics(w io.Writer) {
	metrics.WritePrometheus(w, true)
	metrics.WriteFDMetrics(w)
	Set.WritePrometheus(w)

	// Export start time and uptime in seconds
	fmt.Fprintf(w, "app_start_timestamp %d\n", startTime.Unix())
	fmt.Fprintf(w, "app_uptime_seconds %d\n", int(time.Since(startTime).Seconds()))
	fmt.Fprintf(w, "app_version{version=%q, short_version=%q} 1\n", Version, Version)

	write_os_process_metrics(w) // r20: process_* on darwin (the vendored exporter writes them on Linux/Windows only)

	write_free_disk(w, new_disk_usage(disk_usage_path())) // r20: the datadir's volume once SetDiskPath ran, not the cwd's
	write_file_sizes(w)

	// write kcp metrics, see https://github.com/xtaci/kcp-go/blob/v5.4.20/snmp.go#L9
	write_kcp_metrics(w, kcp.DefaultSnmp)

}

// Dump_metrics_data_directly pushes the exposition to $METRICS_SERVER's VictoriaMetrics import endpoint every 2 s,
// for as long as the process runs (upstream). r28 (rpc-metrics, R28 sweep: 0.0 % covered): the URL builder and the
// loop are split out so a test can run them against a local server and stop the loop; a non-string name no longer
// panics the caller (an unchecked type assertion); the job/instance labels are query-escaped (a hostname or binary
// name with a space or '&' broke the import URL); and each push is counted, metrics_dump_posts_total{result}, where
// upstream discarded every error silently.
func Dump_metrics_data_directly(logger logr.Logger, specificnamei interface{}) {
	if os.Getenv("METRICS_SERVER") == "" { // daemon must have been started with this data
		return
	}
	dump_metrics_loop(logger, os.Getenv("METRICS_SERVER"), specificnamei, nil)
}

var dump_interval = 2 * time.Second

var dump_posts_ok = Set.NewCounter(`metrics_dump_posts_total{result="ok"}`)
var dump_posts_err = Set.NewCounter(`metrics_dump_posts_total{result="error"}`)

// r35 (dero-rft §7 B364, GL35-06, the B153 residual): a reply that is not 2xx (the import endpoint refused or failed
// the push) was counted result="ok" because only the transport error was checked.
var dump_posts_http_err = Set.NewCounter(`metrics_dump_posts_total{result="http_error"}`)

// count_dump_post books one push: ok only for a 2xx reply, http_error for any other status, error for no reply.
func count_dump_post(resp *http.Response, err error) {
	switch {
	case err != nil:
		dump_posts_err.Inc()
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		resp.Body.Close()
		dump_posts_ok.Inc()
	default:
		resp.Body.Close()
		dump_posts_http_err.Inc()
	}
}

// r35 (dero-rft §7 B364, GL35-09): a failed Statfs wrote free_disk_space_bytes 0, which reads as a full disk. The
// gauge is now absent on a failed measurement and disk_usage_errors_total counts the failures.
var disk_usage_errors = Set.NewCounter("disk_usage_errors_total")

type disk_usage_reader interface {
	Available() uint64
	Err() error
}

func write_free_disk(w io.Writer, usage disk_usage_reader) {
	if usage.Err() != nil {
		disk_usage_errors.Inc()
		return
	}
	fmt.Fprintf(w, "free_disk_space_bytes %d\n", usage.Available())
}

// dump_job_name is <hostname>_<binary>[_<specificname>], as upstream built it.
func dump_job_name(specificnamei interface{}) string {
	job_name := ""
	if hname, err := os.Hostname(); err == nil {
		job_name = hname
	}
	if binary_name, err := os.Executable(); err == nil {
		job_name += "_" + filepath.Base(binary_name)
	}
	if specificname, ok := specificnamei.(string); ok && specificname != "" {
		job_name += "_" + specificname
	}
	return job_name
}

// dump_import_url turns the configured server into its import URL: scheme and host kept, path/query/fragment
// dropped, /api/v1/import/prometheus with the job and instance labels.
func dump_import_url(server string, job string, pid int) (string, error) {
	u, err := url.Parse(server)
	if err != nil {
		return "", err
	}
	u.RawQuery, u.Fragment, u.Path, u.RawPath, u.RawFragment = "", "", "", "", ""
	return u.String() + "/api/v1/import/prometheus" + "?extra_label=" + url.QueryEscape("job="+job) +
		"&extra_label=" + url.QueryEscape(fmt.Sprintf("instance=%d", pid)), nil
}

// dump_metrics_loop posts every dump_interval until stop is closed (nil: forever, as upstream).
func dump_metrics_loop(logger logr.Logger, server string, specificnamei interface{}, stop <-chan struct{}) {
	metrics_url, err := dump_import_url(server, dump_job_name(specificnamei), os.Getpid())
	if err != nil {
		logger.Error(err, "err parsing metrics url", "url", server)
		return
	}
	var netTransport = &http.Transport{
		Dial: (&net.Dialer{
			Timeout: 5 * time.Second,
		}).Dial,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	var netClient = &http.Client{
		Timeout:   time.Second * 5,
		Transport: netTransport,
	}
	databuffer := bytes.NewBuffer(nil)
	logger.Info("metrics will be dispatched every 2 secs", "url", metrics_url)
	for {
		select {
		case <-stop:
			return
		case <-time.After(dump_interval):
		}
		databuffer.Reset()
		writePrometheusMetrics(databuffer)

		resp, err := netClient.Post(metrics_url, "text/plain", databuffer)
		count_dump_post(resp, err)
	}
}

// write_kcp_metrics writes the KCP counters (r20, OBS-10). They used to be printed field by field from
// kcp.DefaultSnmp with plain reads while kcp-go updates them with atomics (a data race, and a scrape could mix
// values from different instants) and without "# TYPE" lines. Now one atomic snapshot (Snmp.Copy) is written, each
// series with its TYPE. The series names are unchanged.
func write_kcp_metrics(w io.Writer, live *kcp.Snmp) {
	s := live.Copy()
	for _, m := range []struct {
		name  string
		gauge bool
		v     uint64
	}{
		{"BytesSent", false, s.BytesSent}, {"BytesReceived", false, s.BytesReceived}, {"MaxConn", true, s.MaxConn},
		{"ActiveOpens", false, s.ActiveOpens}, {"PassiveOpens", false, s.PassiveOpens}, {"CurrEstab", true, s.CurrEstab},
		{"InErrs", false, s.InErrs}, {"InCsumErrors", false, s.InCsumErrors}, {"KCPInErrors", false, s.KCPInErrors},
		{"InPkts", false, s.InPkts}, {"OutPkts", false, s.OutPkts}, {"InSegs", false, s.InSegs}, {"OutSegs", false, s.OutSegs},
		{"InBytes", false, s.InBytes}, {"OutBytes", false, s.OutBytes}, {"RetransSegs", false, s.RetransSegs},
		{"FastRetransSegs", false, s.FastRetransSegs}, {"EarlyRetransSegs", false, s.EarlyRetransSegs},
		{"LostSegs", false, s.LostSegs}, {"RepeatSegs", false, s.RepeatSegs}, {"FECFullShardSet", false, s.FECFullShardSet},
		{"FECRecovered", false, s.FECRecovered}, {"FECErrs", false, s.FECErrs}, {"FECParityShards", false, s.FECParityShards},
		{"FECShardSet", false, s.FECShardSet}, {"FECShardMin", false, s.FECShardMin},
		{"RingBufferSndQueue", true, s.RingBufferSndQueue}, {"RingBufferRcvQueue", true, s.RingBufferRcvQueue},
		{"RingBufferSndBuffer", true, s.RingBufferSndBuffer}, {"OOBPackets", false, s.OOBPackets},
	} {
		kind := "counter"
		if m.gauge {
			kind = "gauge"
		}
		fmt.Fprintf(w, "# TYPE KCP_%s %s\nKCP_%s %d\n", m.name, kind, m.name, m.v)
	}
}
