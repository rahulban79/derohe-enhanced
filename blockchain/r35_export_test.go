package blockchain

// R35: test-only export for the external blockchain_test pins. pruned_till is a package-level cache
// (storetopo.go LocatePruneTopo), shared by every throw-away chain in one test binary, so a pin that rewinds must
// start from the unpruned value and restore whatever was there.
func R35UnprunedFloor() (restore func()) {
	old := pruned_till
	pruned_till = -1
	return func() { pruned_till = old }
}
