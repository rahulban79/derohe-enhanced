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

package p2p

import "errors"
import "fmt"

import "github.com/deroproject/derohe/config"
import "github.com/deroproject/derohe/metrics"

// peer has requested some objects, we must respond
// if certain object is not in our list we respond with empty buffer for that slot
// an object is either a block or a tx
func (connection *Connection) GetObject(request ObjectList, response *Objects) error {
	defer handle_connection_panic(connection)
	var err error
	if len(request.Block_list) < 1 && len(request.Tx_list) < 1 && len(request.Chunk_list) < 1 { // we are expecting 1 block or 1 tx
		connection.logger.V(2).Info("malformed object request  received, banning peer", "request", request)
		connection.penalize("malformed_request")
		connection.exit()
		return nil
	}

	if len(request.Block_list) > 4096 || len(request.Tx_list) > 4096 || len(request.Chunk_list) > 128 || len(request.Block_list)+len(request.Tx_list)+len(request.Chunk_list) > 4096 { // we are expecting max 4096 items
		connection.logger.V(2).Info("malformed object request  received, banning peer", "request", request)
		connection.penalize("malformed_request")
		connection.exit()
		return nil
	}

	connection.update(&request.Common) // update common information

	// r35 (B351, P2P-08): the reply is built in memory before it is written, from up to 4096 whole blocks. Stop once
	// its raw bytes pass what any receiver accepts: rpc_cbor_codec.go refuses (and closes on) a frame longer than
	// 5*STARGATE_HE_MAX_BLOCK_SIZE, and the CBOR frame is never shorter than the raw bytes it carries, so no reply
	// refused here would have been accepted. The asker gets an error instead of a frame that kills the connection.
	budget := reply_budget{max: getobject_reply_byte_budget}

	for i := range request.Block_list { // find the block
		var cbl Complete_Block
		bl, err := chain.Load_BL_FROM_ID(request.Block_list[i])
		if err != nil {
			return err
		}
		cbl.Block = bl.Serialize()
		if err = budget.charge(len(cbl.Block)); err != nil {
			return err
		}
		for j := range bl.Tx_hashes {
			var tx_bytes []byte
			if tx_bytes, err = chain.Store.Block_tx_store.ReadTX(bl.Tx_hashes[j]); err != nil {
				return err
			}
			if err = budget.charge(len(tx_bytes)); err != nil {
				return err
			}
			cbl.Txs = append(cbl.Txs, tx_bytes) // append all the txs

		}
		response.CBlocks = append(response.CBlocks, cbl)
	}

	for i := range request.Tx_list { // find the tx on our side
		var tx_bytes []byte
		if tx := chain.Mempool.Mempool_Get_TX(request.Tx_list[i]); tx != nil { // if tx can be satisfied from pool, so be it
			tx_bytes = tx.Serialize()
		} else if tx := chain.Regpool.Regpool_Get_TX(request.Tx_list[i]); tx != nil { // if tx can be satisfied from regpool, so be it
			tx_bytes = tx.Serialize()
		} else if tx_bytes, err = chain.Store.Block_tx_store.ReadTX(request.Tx_list[i]); err != nil {
			return err
		}
		if err = budget.charge(len(tx_bytes)); err != nil {
			return err
		}
		response.Txs = append(response.Txs, tx_bytes) // append all the txs
	}

	for i := range request.Chunk_list { // find the chunk  on our end
		var blid, hhash [32]byte
		copy(blid[:], request.Chunk_list[i][:])
		cid := request.Chunk_list[i][32]
		copy(hhash[:], request.Chunk_list[i][33:])

		if chunk := is_chunk_exist(hhash, cid); chunk == nil {
			return fmt.Errorf("no such chunk %x %x %x cid %d %2x", blid, cid, hhash, cid, cid)
		} else { // we do have the chunk, pass it on
			response.Chunks = append(response.Chunks, *chunk) // append the chunk
		}
	}

	// if everything is OK, we must respond with object response
	fill_common(&response.Common) // fill common info
	response.Sent = request.Sent

	//rlog.Tracef(3, "OBJECT RESPONSE SENT  sent size %d %s", len(serialized), connection.logid)
	return nil
}

// getobject_reply_byte_budget is the receiver's frame limit (rpc_cbor_codec.go): a reply whose raw bytes pass it
// cannot be delivered (r35, B351). A variable only so the test can lower it.
var getobject_reply_byte_budget = 5 * config.STARGATE_HE_MAX_BLOCK_SIZE

var getobject_reply_over_budget = metrics.Set.NewCounter("p2p_getobject_reply_over_budget_total")

var ErrReplyTooLarge = errors.New("reply exceeds the frame limit; ask for fewer objects")

type reply_budget struct {
	used, max uint64
}

func (b *reply_budget) charge(n int) error {
	if b.used += uint64(n); b.used > b.max {
		getobject_reply_over_budget.Inc()
		return ErrReplyTooLarge
	}
	return nil
}
