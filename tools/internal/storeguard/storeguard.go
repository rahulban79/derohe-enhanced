// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

// Package storeguard is the one store-copy guard of the offline tools that open a graviton store (R35 B377, finding
// cr-tools-mirror FX-01). graviton opens a store O_RDWR, so a tool pointed at a live node's store could damage it.
// Before R35 each tool had its own name-based guard that knew only "dero-data" (tools/forensics extract, classstats,
// keydiff, a2) or none at all (tools/emission-audit), so node 2's live store (a --data-dir under
// derohe-persist/node2/data, kept alive by launchd) was unprotected.
//
// A path is refused when, after resolving symlinks (of the path, or of its nearest existing parent), it is equal to
// or inside any live store root:
//
//   - <home>/dero-data                          (node 1's datadir)
//   - <home>/derohe-persist/node2/data          (node 2's datadir)
//   - every entry of DERO_LIVE_STORES           (os.PathListSeparator-separated, for other installations)
//   - the --data-dir of every running derod or simulator process (from `ps`, the launchd-derod parse_ps logic)
//
// Tools whose store-open code is pinned by a sealed forensics dataset (tools/forensics extract.go, a2/guard.go) use
// GuardConfirmation from an init hook in a separate file instead of an edit of the open path.
//
// It fails closed: no home directory, a process list that cannot be read, or a running derod whose --data-dir is not
// absolute (its store is relative to its own working directory, which this process cannot see) is a refusal.
// Paths are compared case-insensitively (APFS and NTFS are case-insensitive by default, so ~/Dero-Data is the store).
//
// Not a consensus path: it reads the process list and the file system and changes nothing.
package storeguard

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Probes are the effects the guard reads; tests replace them with forged ones.
type Probes struct {
	Home   func() (string, error)
	Procs  func() ([]Proc, error)
	Getenv func(string) string
	Self   int
}

// Proc is one running process: pid and argv.
type Proc struct {
	Pid  int
	Argv []string
}

// Default reads the real home directory, `ps -axww -o pid=,command=` and the environment.
func Default() Probes {
	return Probes{
		Home: os.UserHomeDir,
		Procs: func() ([]Proc, error) {
			b, err := exec.Command("ps", "-axww", "-o", "pid=,command=").Output()
			if err != nil {
				return nil, err
			}
			return ParsePS(string(b)), nil
		},
		Getenv: os.Getenv,
		Self:   os.Getpid(),
	}
}

// ParsePS parses `ps -o pid=,command=` output (launchd-derod parse_ps).
func ParsePS(s string) (out []Proc) {
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		out = append(out, Proc{Pid: pid, Argv: f[1:]})
	}
	return
}

// IsNode is true for a derod (derod, derod-<suffix>, derod.<suffix>) or simulator binary. A Go test binary of a node
// package (`go test ./cmd/derod/` runs <tmp>/b001/derod.test -test.paniconexit0 ...) is not a node: its tests run on
// temporary stores, and counting it made every guard test fail closed whenever cmd/derod's tests ran in parallel
// (R35 run 11 race stage, D-45). Both marks are needed: a ".test" name AND a -test.* flag; a node merely named
// derod.test, or a test-named binary without the flags, stays a node.
func IsNode(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	b := filepath.Base(argv[0])
	if isGoTestBinary(b, argv[1:]) {
		return false
	}
	for _, n := range []string{"derod", "simulator"} {
		if b == n || strings.HasPrefix(b, n+"-") || strings.HasPrefix(b, n+".") {
			return true
		}
	}
	return false
}

// isGoTestBinary is true for a `go test` binary: base name <pkg>.test and at least one -test.<flag> argument.
func isGoTestBinary(base string, args []string) bool {
	if !strings.HasSuffix(base, ".test") {
		return false
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-test.") {
			return true
		}
	}
	return false
}

// DataDir is the value of --data-dir=v or "--data-dir v" in argv, and whether the flag is present.
func DataDir(argv []string) (string, bool) {
	for i, a := range argv {
		if a == "--data-dir" {
			if i+1 < len(argv) {
				return argv[i+1], true
			}
			return "", true
		}
		if strings.HasPrefix(a, "--data-dir=") {
			return a[len("--data-dir="):], true
		}
	}
	return "", false
}

// LiveStores lists the live store roots (see the package comment). An error means the list is unknown: refuse.
func (p Probes) LiveStores() ([]string, error) {
	home, err := p.Home()
	if err != nil || home == "" {
		return nil, fmt.Errorf("refused: no home directory, the live node stores cannot be ruled out (%v)", err)
	}
	roots := []string{filepath.Join(home, "dero-data"), filepath.Join(home, "derohe-persist", "node2", "data")}
	for _, e := range filepath.SplitList(p.Getenv("DERO_LIVE_STORES")) {
		if e = strings.TrimSpace(e); e != "" {
			roots = append(roots, e)
		}
	}
	procs, err := p.Procs()
	if err != nil {
		return nil, fmt.Errorf("refused: the process list cannot be read, a running node's store cannot be ruled out (%v)", err)
	}
	for _, q := range procs {
		if q.Pid == p.Self || !IsNode(q.Argv) {
			continue
		}
		d, ok := DataDir(q.Argv)
		if !ok || !filepath.IsAbs(d) {
			return nil, fmt.Errorf("refused: node pid %d runs with no absolute --data-dir (its store is relative to its "+
				"own working directory), so it cannot be ruled out: stop it or give it an absolute --data-dir", q.Pid)
		}
		roots = append(roots, d)
	}
	return roots, nil
}

// resolve is the cleaned absolute path with symlinks resolved, of the path itself or (when it does not exist yet)
// of its nearest existing parent.
func resolve(p string) string {
	p = filepath.Clean(p)
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	rest := ""
	for d := p; ; {
		parent := filepath.Dir(d)
		rest = filepath.Join(filepath.Base(d), rest)
		if parent == d {
			return p
		}
		if r, err := filepath.EvalSymlinks(parent); err == nil {
			return filepath.Join(r, rest)
		}
		d = parent
	}
}

// within is true when path equals root or lies under it (case-insensitive).
func within(path, root string) bool {
	path, root = strings.ToLower(filepath.Clean(path)), strings.ToLower(filepath.Clean(root))
	return path == root || strings.HasPrefix(path, strings.TrimSuffix(root, string(filepath.Separator))+string(filepath.Separator))
}

// LiveRoot returns the live store root that contains path ("" when none), comparing both the cleaned and the
// symlink-resolved forms of each side. An error means the live stores are unknown: the caller refuses.
func (p Probes) LiveRoot(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	roots, err := p.LiveStores()
	if err != nil {
		return "", err
	}
	forms := []string{filepath.Clean(abs), resolve(abs)}
	for _, r := range roots {
		for _, rf := range []string{filepath.Clean(r), resolve(r)} {
			for _, f := range forms {
				if within(f, rf) {
					return r, nil
				}
			}
		}
	}
	return "", nil
}

// Refuse returns an error when path is (inside) a live store or the live stores cannot be listed; nil otherwise.
func (p Probes) Refuse(path string) error {
	root, err := p.LiveRoot(path)
	if err != nil {
		return err
	}
	if root != "" {
		return fmt.Errorf("refused: %s is inside the node's datadir %s (a live store; graviton opens O_RDWR): work on a copy outside it", path, root)
	}
	return nil
}

// CheckCopy is the full rule of a tool that opens a store copy: the path is absolute-resolved, not (inside) a live
// store, and envName (when not "") names this exact absolute path. Returns the absolute path.
func (p Probes) CheckCopy(path, envName string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if err := p.Refuse(abs); err != nil {
		return "", err
	}
	if envName != "" && p.Getenv(envName) != abs {
		return "", fmt.Errorf("refused: %s must name this exact copy (graviton opens O_RDWR)", envName)
	}
	return abs, nil
}

// GuardConfirmation is the guard of a tool that opens a store only when the environment variable `name` equals the
// opened path exactly (tools/forensics openCopy: FORENSICS_STORE_COPY_OK; tools/forensics/a2: FORENSICS_A2_DATADIR_OK).
// Refusing the confirmation itself when it names a live store guards every open of such a tool without editing the
// open path (those files are pinned by the sealed forensics datasets). An unset confirmation opens nothing: nil, and
// the process list is not read.
func (p Probes) GuardConfirmation(name string) error {
	v := p.Getenv(name)
	if v == "" {
		return nil
	}
	if err := p.Refuse(v); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// GuardConfirmation is Default().GuardConfirmation.
func GuardConfirmation(name string) error { return Default().GuardConfirmation(name) }

// Refuse is Default().Refuse.
func Refuse(path string) error { return Default().Refuse(path) }

// CheckCopy is Default().CheckCopy.
func CheckCopy(path, envName string) (string, error) { return Default().CheckCopy(path, envName) }
