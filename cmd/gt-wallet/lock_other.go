//go:build !unix

package main

import "os"

// lockWallet (R36g GT-B185): no flock on this platform; gt-wallet is built for macOS/Linux only.
func lockWallet(file string) (*os.File, error) { return nil, nil }
