package explorerlib

// r35 (dero-rft §7 B365, CMD-13): the explorer binds synchronously and returns the bind error; no goroutine writes
// the error StartServer returns (run with -race).

import (
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
)

func TestR35ExplorerListenFailsClosed(t *testing.T) {
	logger = logr.Discard()
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	busy := held.Addr().String()
	if err := listen_and_serve(new_http_server(busy, http.NewServeMux()), busy); err == nil {
		t.Fatal("a port in use was not reported")
	}

	free, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := free.Addr().String()
	free.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "r35") })
	srv := new_http_server(addr, mux)
	if err := listen_and_serve(srv, addr); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get("http://" + addr + "/") // served at once: no sleep needed after a synchronous bind
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "r35" {
		t.Fatalf("body %q", b)
	}

	src, err := os.ReadFile("explorerlib.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "\treturn listen_and_serve(server, listen_address)\n}") || strings.Contains(string(src), "err = server.ListenAndServe()") {
		t.Fatal("StartServer does not bind through listen_and_serve")
	}
	main, err := os.ReadFile("../explorer.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(main), "listen_address); err != nil {\n\t\tfmt.Fprintf(os.Stderr, \"explorer: cannot start: %v\\n\", err)\n\t\tos.Exit(1)") {
		t.Fatal("the explorer does not exit 1 when StartServer fails")
	}
}
