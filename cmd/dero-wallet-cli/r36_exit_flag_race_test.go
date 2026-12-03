package main

import (
	"os"
	"regexp"
	"sync"
	"testing"

	"github.com/deroproject/derohe/globals"
)

// r36 B382 (a): globals.Exit_In_Progress is written only through set_exit_in_progress (under prompt_mutex), the lock
// its readers take. Run with -race: an unlocked write in set_exit_in_progress is a reported data race against the
// locked reader below (the update_prompt goroutine pattern); the source scan catches a new unlocked write elsewhere.
func TestR36ExitFlagWrittenUnderPromptMutex(t *testing.T) {
	old := globals.Exit_In_Progress
	defer func() { globals.Exit_In_Progress = old }()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // the update_prompt / main-loop reader
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			prompt_mutex.Lock()
			_ = globals.Exit_In_Progress
			prompt_mutex.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			set_exit_in_progress()
		}
	}()
	wg.Wait()
	if !globals.Exit_In_Progress {
		t.Fatal("set_exit_in_progress did not set the flag")
	}

	// every write in this package is the helper's, or sits between prompt_mutex.Lock() and Unlock()
	write := regexp.MustCompile(`globals\.Exit_In_Progress\s*=[^=]`)
	for _, f := range []string{"main.go", "prompt.go", "easymenu_pre_open.go", "easymenu_post_open.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := regexp.MustCompile("\n").Split(string(b), -1)
		for i, l := range lines {
			if !write.MatchString(l) {
				continue
			}
			locked := false
			for j := i - 1; j >= 0 && j >= i-3; j-- {
				if regexp.MustCompile(`prompt_mutex\.Lock\(\)`).MatchString(lines[j]) {
					locked = true
				}
			}
			if !locked {
				t.Errorf("%s:%d writes globals.Exit_In_Progress without prompt_mutex: %s", f, i+1, l)
			}
		}
	}
}
