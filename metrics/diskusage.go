//go:build !windows && !js
// +build !windows,!js

package metrics

import "syscall"

// DiskUsage contains usage data and provides user-friendly access methods
type DiskUsage struct {
	stat *syscall.Statfs_t
	err  error
}

// NewDiskUsage returns an object holding the disk usage of volumePath. r35 (dero-rft §7 B364, GL35-09): the Statfs
// error was discarded (the comment promised nil on error, the code returned a zeroed stat), so a failed call read
// as 0 bytes available, the same as a full disk. The object is still never nil (callers read it directly; a zero
// Available() keeps prune_preflight failing closed), but Err() now reports the failure.
func NewDiskUsage(volumePath string) *DiskUsage {

	var stat syscall.Statfs_t
	err := syscall.Statfs(volumePath, &stat)
	return &DiskUsage{&stat, err}
}

// Err is the error of the Statfs call (nil: the numbers are real).
func (du *DiskUsage) Err() error { return du.err }

// Free returns total free bytes on file system
func (du *DiskUsage) Free() uint64 {
	return du.stat.Bfree * uint64(du.stat.Bsize)
}

// Available return total available bytes on file system to an unprivileged user
func (du *DiskUsage) Available() uint64 {
	return uint64(du.stat.Bavail) * uint64(du.stat.Bsize)
}

// Size returns total size of the file system
func (du *DiskUsage) Size() uint64 {
	return uint64(du.stat.Blocks) * uint64(du.stat.Bsize)
}

// Used returns total bytes used in file system
func (du *DiskUsage) Used() uint64 {
	return du.Size() - du.Free()
}

// Usage returns percentage of use on the file system
func (du *DiskUsage) Usage() float32 {
	return float32(du.Used()) / float32(du.Size())
}
