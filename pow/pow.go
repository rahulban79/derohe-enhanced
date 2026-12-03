// Package pow is a test hook that wraps the old AstroBWT (POW16) hash.
//
// Deprecated: no package of this module imports pow (R36 B383, import census harness/kat/test_dead_pkg_r36a.py);
// the PoW of a miniblock is astrobwt/astrobwtv3 (block/miniblock.go). Kept only so an outside importer still builds.
package pow

//import "crypto/sha256"
import "github.com/deroproject/derohe/cryptography/crypto"
import "github.com/deroproject/derohe/astrobwt"

// patch algorithm in here to conduct various tests
func Pow(input []byte) (output crypto.Hash) {
	//return SimplePow(input)
	return astrobwt.POW16(input)
}

// replace with a different pow
/*
func SimplePow(input []byte) (output crypto.Hash) {
	return crypto.Hash(sha256.Sum256(input))
}
*/
