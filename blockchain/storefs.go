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

package blockchain

// this file implements a filesystem store which is used to store blocks/transactions directly in the file system

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"io/ioutil"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/deroproject/derohe/globals"
)

type storefs struct {
	basedir string
}

// TODO we need to enable big support or shift to object store at some point in time
func (s *storefs) getpath(h [32]byte) string {
	// if you wish to use 3 level indirection, it will cause 16 million inodes to be used, but system will be faster
	//return  filepath.Join(filepath.Join(s.basedir, "bltx_store"), fmt.Sprintf("%02x", h[0]), fmt.Sprintf("%02x", h[1]), fmt.Sprintf("%02x", h[2]))
	// currently we are settling on 65536 inodes
	return filepath.Join(filepath.Join(s.basedir, "bltx_store"), fmt.Sprintf("%02x", h[0]), fmt.Sprintf("%02x", h[1]))
}

func (s *storefs) getpathtx(h [32]byte) string {
	// if you wish to use 3 level indirection, it will cause 16 million inodes to be used, but system will be faster
	//return  filepath.Join(filepath.Join(s.basedir, "bltx_store"), fmt.Sprintf("%02x", h[0]), fmt.Sprintf("%02x", h[1]), fmt.Sprintf("%02x", h[2]))
	// currently we are settling on 65536 inodes
	return filepath.Join(filepath.Join(s.basedir, "bltx_store"), fmt.Sprintf("%02x", h[16]), fmt.Sprintf("%02x", h[17]))
}

// the filename stores the following information
// hex  block id (64 chars).block._ rewards (decimal) _ difficulty _ cumulative difficulty

func (s *storefs) ReadBlock(h [32]byte) ([]byte, error) {
	defer globals.Recover(0)
	var dummy [32]byte
	if h == dummy {
		return nil, fmt.Errorf("empty block")
	}

	dir := s.getpath(h)

	fd, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer fd.Close()

	filename_start := fmt.Sprintf("%x.block", h[:])

	for {
		files, err := fd.Readdirnames(1024)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			if strings.HasPrefix(file, filename_start) {
				//fmt.Printf("Reading block with filename %s\n", file.Name())
				file := filepath.Join(dir, file)
				return os.ReadFile(file)
			}
		}
	}

	return nil, os.ErrNotExist
}

// on windows, we see an odd behaviour where some files could not be deleted, since they may exist only in cache
func (s *storefs) DeleteBlock(h [32]byte) error {
	dir := s.getpath(h)

	fd, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer fd.Close()

	filename_start := fmt.Sprintf("%x.block", h[:])
	var found bool

	for {
		files, err := fd.Readdirnames(1024)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		for _, file := range files {
			if strings.HasPrefix(file, filename_start) {
				file := filepath.Join(dir, file)
				err = os.Remove(file)
				if err != nil {
					//return err
				}
				found = true
			}
		}
	}

	if found {
		return nil
	}

	return os.ErrNotExist
}

func (s *storefs) ReadBlockDifficulty(h [32]byte) (*big.Int, error) {
	dir := s.getpath(h)

	fd, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer fd.Close()

	filename_start := fmt.Sprintf("%x.block", h[:])
	for {
		files, err := fd.Readdirnames(1024)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}

		for _, file := range files {
			if strings.HasPrefix(file, filename_start) {
				diff := new(big.Int)

				parts := strings.Split(file, "_")
				if len(parts) != 4 {
					panic("such filename cannot occur")
				}

				_, err := fmt.Sscan(parts[1], diff)
				if err != nil {
					return nil, err
				}
				return diff, nil
			}
		}
	}

	return nil, os.ErrNotExist
}

// this cannot be cached
func (chain *Blockchain) ReadBlockSnapshotVersion(h [32]byte) (uint64, error) {
	return chain.Store.Block_tx_store.ReadBlockSnapshotVersion(h)
}
func (s *storefs) ReadBlockSnapshotVersion(h [32]byte) (uint64, error) {
	dir := s.getpath(h)

	fd, err := os.Open(dir)
	if err != nil {
		return 0, err
	}
	defer fd.Close()

	// windows has a caching issue, so earlier versions may exist at the same time
	// so we mitigate it, by using the highest version

	filename_start := fmt.Sprintf("%x.block", h[:])

	var biggest_ss_version uint64
	for {
		files, err := fd.Readdirnames(1024)
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, err
		}
		for _, file := range files {
			if strings.HasPrefix(file, filename_start) {
				var ssversion uint64
				parts := strings.Split(file, "_")
				if len(parts) != 4 {
					panic("such filename cannot occur")
				}
				_, err := fmt.Sscan(parts[2], &ssversion)
				if err != nil {
					return 0, err
				}
				if ssversion > biggest_ss_version {
					biggest_ss_version = ssversion
				}

			}
		}
	}

	if biggest_ss_version > 0 {
		return biggest_ss_version, nil
	}
	return 0, os.ErrNotExist

}

func (chain *Blockchain) ReadBlockHeight(h [32]byte) (uint64, error) {
	if heighti, ok := chain.cache_BlockHeight.Get(h); ok {
		height := heighti.(uint64)
		return height, nil
	}

	height, err := chain.Store.Block_tx_store.ReadBlockHeight(h)
	if err == nil && chain.cache_enabled {
		chain.cache_BlockHeight.Add(h, height)
	}
	return height, err
}

func (s *storefs) ReadBlockHeight(h [32]byte) (uint64, error) {
	dir := s.getpath(h)

	fd, err := os.Open(dir)
	if err != nil {
		return 0, err
	}
	defer fd.Close()

	filename_start := fmt.Sprintf("%x.block", h[:])
	for {
		files, err := fd.Readdirnames(1024)
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, err
		}

		for _, file := range files {
			if strings.HasPrefix(file, filename_start) {
				var height uint64
				parts := strings.Split(file, "_")
				if len(parts) != 4 {
					panic("such filename cannot occur")
				}
				_, err := fmt.Sscan(parts[3], &height)
				if err != nil {
					return 0, err
				}
				return height, nil
			}
		}
	}

	return 0, os.ErrNotExist
}

func (s *storefs) WriteBlock(h [32]byte, data []byte, difficulty *big.Int, ss_version uint64, height uint64) (err error) {
	dir := s.getpath(h)
	file := filepath.Join(dir, fmt.Sprintf("%x.block_%s_%d_%d", h[:], difficulty.String(), ss_version, height))
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return ioutil.WriteFile(file, data, 0600)
}

func (s *storefs) ReadTX(h [32]byte) ([]byte, error) {
	{ // legacy code
		dir := s.getpath(h)
		file := filepath.Join(dir, fmt.Sprintf("%x.tx", h[:]))
		if data, err := ioutil.ReadFile(file); err == nil {
			return data, nil
		}
	}

	dir := s.getpathtx(h)
	file := filepath.Join(dir, fmt.Sprintf("%x.tx", h[:]))
	res, err := ioutil.ReadFile(file)
	if err != nil {
		logger.V(4).Info("cannot read tx", "tx", fmt.Sprintf("%x", h), "err", err)
		return nil, fmt.Errorf("tx %x not found", h[:])
	}

	return res, nil
}

func (s *storefs) WriteTX(h [32]byte, data []byte) (err error) {
	dir := s.getpathtx(h)
	file := filepath.Join(dir, fmt.Sprintf("%x.tx", h[:]))

	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	if r36_legacy_storage { // test-only switch to the pre-r36 in-place write (truncate + write)
		return ioutil.WriteFile(file, data, 0600)
	}
	return write_tx_atomic(file, data)
}

// r36 B344 (storage-write-tx-atomic, user decision D-58, coordinator D-60): WriteTX truncated and rewrote an existing
// tx file in place, so a crash mid-write left a torn body under a valid name, and from HF3 on every later block that
// re-includes the txid fails 'TX data mismatch' for good. Now a file that already holds these bytes is left untouched,
// and otherwise the bytes go to a temp file in the same directory (its name never ends in ".tx", so neither ReadTX,
// migrate_old_tx nor the storecheck census takes it for a tx), are fsynced, and the temp is renamed over the target:
// a reader sees the old file or the new one, never a partial one. The final bytes are the ones WriteFile wrote.
var r36_tx_rename = os.Rename // test-only hook: a test makes the rename fail to prove the old file survives

func write_tx_atomic(file string, data []byte) (err error) {
	if old, rerr := ioutil.ReadFile(file); rerr == nil && bytes.Equal(old, data) {
		return nil
	}
	tmp, err := ioutil.TempFile(filepath.Dir(file), filepath.Base(file)+".tmp*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return r36_tx_rename(tmp.Name(), file)
}

func (s *storefs) DeleteTX(h [32]byte) (err error) {

	{ // legacy code
		dir := s.getpath(h)
		file := filepath.Join(dir, fmt.Sprintf("%x.tx", h[:]))
		err = os.Remove(file)
		if err == nil {
			return
		}
	}

	dir := s.getpathtx(h)
	file := filepath.Join(dir, fmt.Sprintf("%x.tx", h[:]))
	return os.Remove(file)
}

// migrate old tx folder structure to new structure
func (s *storefs) migrate_old_tx() {
	var h [32]byte
	dir := s.getpath(h)

	fd, err := os.Open(dir)
	if err != nil {
		return
	}
	defer fd.Close()

	migrated := 0

	files, err := fd.Readdirnames(0)

	if len(files) > 99*1024 {
		fmt.Printf("Migrating old tx data, Please wait, it might take couple of secs to minutes (depending on storage speed).\n")
		defer func() {
			fmt.Printf("Migrated %d txs to new structure\n", migrated)
		}()
	} else {
		return
	}

	if err != nil {
		return
	}

	for _, file := range files {
		if strings.HasSuffix(file, ".tx") {

			data, err := os.ReadFile(filepath.Join(dir, file))
			if err != nil {
				continue
			}

			txhash, err := hex.DecodeString(strings.TrimSuffix(file, ".tx"))
			if err != nil {
				continue
			}

			if migrated%1000 == 0 {
				fmt.Printf("migrated %d/%d files\n", migrated, len(files))
			}

			copy(h[:], txhash[:])
			s.migrate_one_tx(h, data)
			migrated++

		}

	}

}

// r36 B345 (storage-crash-safety, user decision D-58): move one tx to the new layout. The pre-r36 order deleted first
// and then wrote, so a crash (or a failed write) between the two lost the tx. Now the new copy is written first and
// only then is the legacy copy removed; the final files are the ones delete-then-write left.
func (s *storefs) migrate_one_tx(h [32]byte, data []byte) {
	if r36_legacy_storage {
		s.DeleteTX(h) // this will delete legacy version
		s.WriteTX(h, data)
		return
	}
	if err := s.WriteTX(h, data); err == nil && s.getpath(h) != s.getpathtx(h) {
		os.Remove(filepath.Join(s.getpath(h), fmt.Sprintf("%x.tx", h[:])))
	}
}

// r36 B345: the file name WriteBlock gives a block (the same format string)
func block_filename(h [32]byte, difficulty *big.Int, ss_version uint64, height uint64) string {
	return fmt.Sprintf("%x.block_%s_%d_%d", h[:], difficulty.String(), ss_version, height)
}

// r36 B345: remove every stored copy of block h except the file named keep (the one just written)
func (s *storefs) delete_block_except(h [32]byte, keep string) {
	dir := s.getpath(h)
	fd, err := os.Open(dir)
	if err != nil {
		return
	}
	defer fd.Close()
	filename_start := fmt.Sprintf("%x.block", h[:])
	files, _ := fd.Readdirnames(0)
	for _, file := range files {
		if strings.HasPrefix(file, filename_start) && file != keep {
			os.Remove(filepath.Join(dir, file))
		}
	}
}
