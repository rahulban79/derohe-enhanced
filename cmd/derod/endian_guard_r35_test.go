package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/deroproject/derohe/astrobwt/astrobwtv3"
)

func TestR35EndianRefusal(t *testing.T) {
	if err := endian_refusal(true, "arm64"); err != nil {
		t.Fatalf("a little-endian build is refused: %v", err)
	}
	err := endian_refusal(false, "s390x")
	if err == nil || !strings.Contains(err.Error(), "refuses to start") || !strings.Contains(err.Error(), "s390x") {
		t.Fatalf("a big-endian build is not refused: %v", err)
	}
	// this host's build passes, and the hook exits with the distinct code only on a refusal
	saved := endian_exit
	defer func() { endian_exit = saved }()
	code := -1
	endian_exit = func(c int) { code = c }
	refuse_big_endian()
	if astrobwtv3.LittleEndian && code != -1 {
		t.Fatalf("little-endian host exited %d", code)
	}
	if !astrobwtv3.LittleEndian && code != exit_big_endian {
		t.Fatalf("big-endian host: exit %d, want %d", code, exit_big_endian)
	}
}

// the refusal is the first statement of main, before any store or port is opened
func TestR35EndianRefusalFirstInMain(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^func main\(\) \{\n\trefuse_big_endian\(\)`).Match(b) {
		t.Fatal("refuse_big_endian() is not the first statement of main")
	}
}
