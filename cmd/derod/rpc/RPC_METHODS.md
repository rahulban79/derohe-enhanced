# derod JSON-RPC method list

Endpoints: `POST /json_rpc` (HTTP) and `/ws` (WebSocket, also receives `Block`/`MiniBlock` push notifications).
Every `DERO.*` method also answers under its historical lower-case alias where one is listed.
Registration: `cmd/derod/rpc/websocket_server.go` (`servicemux`, `historical_apis`). Request types for the
original methods live in `rpc/daemon_rpc.go` (consensus-listed, frozen); types for local additions live in
`cmd/derod/rpc`.

## Original methods

| Method | Alias | Params | Notes |
|---|---|---|---|
| DERO.Echo / DERO.Ping | | `[]string` / - | liveness |
| DERO.GetInfo | getinfo, get_info | - | `averageblocktime50` is timestamp-derived; use GetSyncInfo to know if the node is at the tip; r25: `alt_blocks_count` is assigned (settled alt blocks since start, GetConsensusStats) |
| DERO.GetBlock | getblock | `{hash}` or `{height}` (topoheight) | header + blob + json |
| DERO.GetBlockHeaderByTopoHeight | getblockheaderbytopoheight | `{topoheight}` | |
| DERO.GetBlockHeaderByHash | getblockheaderbyhash | `{hash}` | |
| DERO.GetLastBlockHeader | getlastblockheader | - | |
| DERO.GetTxPool | gettxpool | - | txids only (see GetTxPoolDetail) |
| DERO.GetTransaction | gettransactions | `{txs_hashes, decode_as_json}` | |
| DERO.SendRawTransaction | sendrawtransaction | `{tx_as_hex}` | |
| DERO.GetBlockTemplate / DERO.SubmitBlock | getblocktemplate / submitblock | | mining |
| DERO.GetHeight / DERO.GetBlockCount | getheight / getblockcount | - | |
| DERO.GetEncryptedBalance | getencryptedbalance | `{address, topoheight, ...}` | wallets |
| DERO.GetRandomAddress | getrandomaddress | `{scid}` | ring members |
| DERO.GetSC | getsc | `{scid, code, variables, keysstring, ...}` | |
| DERO.GetGasEstimate | getgasestimate | transfer params | |
| DERO.NameToAddress | nametoaddress | `{name, topoheight}` | |

## Local additions (read-only, not consensus-visible)

| Method | Since | Params | Limits | Returns |
|---|---|---|---|---|
| DERO.GetSyncInfo | r12 | - | O(peers) | synced/syncing/stalled/isolated, tip age, lag, counters; r19: `chain_fingerprint` (HF3 fork-block side: `v3 ...`, `v2-remnant ...`, `not reached`, `n/a`), `v2_chain_peers_seen_7d`; r35: `p2p_nat.gateway`, `external_ip`, `external_port` and `probe` are answered to this machine's own programs only (loopback, no foreign Origin); remote and cross-site callers get `mode`, `active`, `protocol`, `renewals`, `failures`, `verdict` and address-free `error`/`warning` (`rpc_syncinfo_nat_redacted_total`) |
| DERO.GetMiningOutcome | r13 | - | bounded ring | paid / orphaned / pending miniblocks this node submitted |
| DERO.GetSupplyAudit | r18 | - | one walker (waiters honour their ctx); answer cached per chain tip (topoheight + block id), so it always audits the tip read when the call started (r19) | plaintext SC-held DERO vs formula supply; r19 fields `cached`, `compute_ms` |
| DERO.GetEmissionAudit | r23 | - | O(1): a copy of the background auditor's state; the audit itself runs once per block (glue/emission, ~5 ms CPU/block measured offline); `DERO_EMISSION_AUDIT=0` disables it | per-block verdicts (`ok`, `ok_sc`, `ok_sc_partial` (r36 B33: an SC payout stopped part-way, the rest burned), `sc_unexplained`, `skipped`, `error`, `ALERT`), the emission segment (`segment_from/to`, `verified_heights`, `observed_emission` vs `formula_emission`, `emission_consistent`), fees redistributed, SC deposits/payouts, payees verified, cpu, last alerts, notable plaintext flows (>= 100 ppm of formula supply), recent reports. Proves only that no plaintext value moved outside the published (C, D) deltas, the emission formula, registrations and SC accounting; value inside encrypted amounts is invisible |
| DERO.GetBlockHeadersRange | r19 | `{start_topoheight, end_topoheight}` inclusive | <= 100 headers; end clipped to top; 2 range calls node-wide | `headers[]` (same objects as GetBlockHeaderByTopoHeight); r25: plus `fees` (sum of the txs' fee fields, null if a tx is unreadable), `first_seen_ms` (this node's clock at the first chunk/offer; 0 = not seen live) and `first_seen_local`; `miners[]` keeps an unresolved key "unknown" in its own slot (CO24-C7) |
| DERO.GetMiniBlocks | r19 | `{hash}` or `{topoheight}` | one block (<= 10 miniblocks) | per miniblock: hash, final, highdiff, past, `timestamp16`, `time_ms_estimate`, `ms_before_block`, keyhash, miner address (resolved against the block's own topoheight state), integrator flag; r25: `first_seen_ms` (first accepted notification; finals are never propagated alone, so 0 unless mined here) |
| DERO.GetConsensusStats | r25 | `{block_hashes, miniblock_hashes}` (optional, hex) | <= 100 hashes of each kind; foreign-socket cost 4 | `counters` (miniblock refusals and block rejections by reason since start, duplicate offers), `alt_blocks` (settled alt blocks: count = GetInfo `alt_blocks_count`, unsettled, tracked, newest 256 listed with height and first-seen), `reorg` (the reorg monitor incl. `lifetime`, persisted in `<datadir>/reorg_monitor.json` across restarts), `first_seen[]` per requested hash. No peer is named; the log lines name the sender by its peer_id. Read-only, not consensus-visible |
| DERO.GetDifficultyHistory | r19 | `{count, end_topoheight}` (0 = top; default 100) | <= 1000 points; 2 range calls node-wide | ascending points {topoheight, height, hash, difficulty, timestamp_ms} + mean difficulty, mean block time, hashrate estimate (= mean difficulty, as GetInfo) |
| DERO.GetTxPoolDetail | r19 | `{limit}` (default 100) | <= 1000 entries | per tx: pool, type, size, fee, fee_per_kb, payloads, ring size, height built, sc, burn; mempool by fee/KB first |
| DERO.GetPeerInfo | r19 | - | <= 256 peers, ACTIVE connections only; served on a loopback `--rpc-bind` only unless `ENABLE_PUBLIC_PEER_INFO=1` (it lists peer IPs) | address, direction, heights, top version, latency, clock offset, connected time, bytes, first-relay score, miniblock first/total, version, tag, pruned; `v2_chain_peers_seen_7d` |
| DERO.GetTxStatus | r20 | `{txids: [hex,...]}` | 1..64 txids (more is an error); more than 8 takes one of the 2 node-wide range slots; ctx checked per txid | `topoheight` (tip) + per txid: `state` (mined = in a topo-ordered block within the tx's height window, the GetTransaction ValidBlock rule, which does not prove execution; unconfirmed = in a valid block that has no topological position; pool, regpool, orphaned = stored but no valid block found, which includes a height window outside the indexed range on a pruned node; unknown, invalid_txid), `topoheight`, `block_hash`, `confirmations`. Measured on the live node (r23b, loopback, 100 calls): 16.8 ms p50 for 1 mined txid, 89 ms for 8, GetTransaction 23 ms (both IS_TX_Valid-bound); settled txids are now served from a verified cache (below); pair it with the `/ws` Block push for one call per block r23 finality (reorg-safe, from the consensus rule, not a confirmation count): result `stable_height` (GetInfo's), `final_height`; per mined tx `height`, `final`, `blocks_to_final`. `final` = the tx's block height <= the highest height s <= height - STABLE_LIMIT - 1 that holds exactly one block: consensus refuses blocks below height - 8 (blockchain.go:481-484), so s can never get a sibling and the order at and below it is settled whatever tip wins. Normally `final` turns true 9 heights after the block (about 9 x 18 s); the scan looks at most 64 heights (-1 if none). WatchTx answers and TxStatus pushes carry the same fields |
| DERO.GetFeeEstimate | r23 | `{size}` (optional, bytes, <= 300 KiB) | one pass over the ready mempool, cached 1 s per (topoheight, pool size) | `min_fee_per_kb` (consensus floor: 20 per started KB), `pool_txs`, `pool_bytes`, `block_capacity_bytes` (10,645,504 = max block - 100 KiB, what a template fills), `blocks_to_clear`, `next_block_fee_per_byte` (0 = the floor gets in; else pay this many atomic units PER BYTE), pool fee/KB p10/p50/p90, `pool_fee_per_byte_zero`, and with `size`: `floor_for_size`, `fee_for_size`. The node's template takes the ready pool in FeesPerByte order, and FeesPerByte is an integer `fee / size` (mempool.go:184): every tx paying less than 1 atomic unit per byte ranks 0, in no order, so a higher fee only helps in whole steps of 1 per byte (1024/KB, 51x the floor). Estimate: the template also skips txs for nonce/history/age reasons |
| DERO.WatchTx | r21 | `{txids: [hex,...], confirmations, remove}` (`/ws` only) | <= 64 watched txids per socket, 4096 node-wide (more is an error); `confirmations` 1..128, default 10 | the current GetTxStatus object of each txid (`txs`) and `watching`. Then a `TxStatus` push `{topoheight, txs: [...]}` whenever a watched txid changes state (unknown/pool/mined/orphaned, also back after a reorg) and at every new confirmation until `confirmations`, after which the watch ends; a txid still `unknown` after 10 min is listed once in `expired` and dropped (foreign sockets: 512 watches in total). Each distinct txid is checked once per check however many sockets watch it; mined txids only at a new block |
| DERO.GetMonetaryIntegrity | r23b | `{list}` (optional bool: include the 75 table entries) | O(1): the table facts are computed once (75 entries), the rest are copies of in-memory counters; measured 0.7-1.1 ms p50 on a mainnet clone (loopback, includes HTTP) | `emission`: GetEmissionAudit's cumulative totals without its block lists; `hf3_exemption`: `entries` (75), `min_height`/`max_height` (7,415,466..7,497,942), `hf3_height`, `all_below_hf3`, `tx_parity_true`, `parity_true` (the field execution swaps in; the table never sets it: 0), `last_includable_height` (= max_height + TX_VALIDITY_HEIGHT - 1, blockchain.go:786: no block above it can carry any entry), `window_closed`, `cache_key_rule`, `digest` = sha256 over the entries' lines `txid bl_tips height tx_parity parity` sorted by txid (`digest_format`; recomputing it from blockchain/hardfork_fixes.go with any script gives f5e56ab3...ecdb at 21cd5b7); `finality`: the reorg monitor's counters and `last` event, `final_violations` (must stay 0); `limits`: what none of it proves (value inside encrypted amounts, only the audited segment, the table's honesty). `status` ALERT on an emission alert, a finality violation, or (mainnet) a table entry at or above HF3 |

Cost notes: range methods share a 2-slot semaphore (`RANGE_CONCURRENCY`); a caller whose context ends while
waiting gets `busy`. Every loop checks the request context, so a disconnected client stops costing store reads.

Transport limits (r19, cmd/derod/rpc/ws_hardening.go; loopback clients are exempt from all three): a remote address
may have 32 `/json_rpc` requests in flight and 64 open websockets (more get HTTP 429), and a remote JSON-RPC batch of
more than 256 requests is refused with HTTP 413. Websocket pushes: a client whose previous push of the same class
(Block/Height/BlockInfo bundle, or MiniBlock) is still being written is skipped for that event and counted in
`rpc_ws_push_skipped_total`; its 60 s write deadline then closes it if it never reads.

Reorg event (r23b, reorg_events.go): `DERO.Subscribe {"events":["Reorg"]}` adds a `Reorg` push before the Block/Height
bundle of every block that replaced a block the node had ordered at one of the last 32 topoheights (or removed one):
`{seq, fork_topoheight, replaced, lowest_replaced_height, old_topoheight, new_topoheight, new_top_hash, old_hashes,
final_height_before, final_violated, local_rewind}`. A wallet that cached anything per topoheight re-reads from `fork_topoheight`.
`BlockInfo` carries `reorg_seq` (omitted while 0): a jump without a Reorg push means the push was skipped (the socket
was still writing the previous bundle) and the client should re-read from its last checked topoheight; the last event is
also in `DERO.GetMonetaryIntegrity` `finality.last`. The same check tests the r23 finality rule live: a replaced block at
or below the `final_height` announced at the previous block counts in `rpc_reorg_final_violations_total` (logged at
ERROR, flips GetMonetaryIntegrity to ALERT, empties the settled-tx cache). A local rewind (console `pop`, a SyncNode
resync: the chain height drops and only topoheights above the new top vanish, or the height drops to or below the
previous final height) is pushed with `local_rewind: true`, counted in `rpc_reorg_local_rewinds_total` /
`finality.local_rewinds`, and never judged as a violation. Cost measured on a simulator chain: 154-335 us
per block (32 topo reads, one height lookup per new block id, one final-height scan). Series `rpc_reorgs_observed_total`,
`rpc_reorg_replaced_topoheights_total`. Subscribe names: `BlockInfo`, `MiniBlock`, `Reorg`, `TxPool`.

Settled-tx cache (r23b, tx_status_final_cache.go; `DERO_TXSTATUS_CACHE=0` turns it off): GetTxStatus and WatchTx keep
the answer for a mined tx once the whole window IS_TX_Valid scans (block height + 2*TX_VALIDITY_HEIGHT) is at or below
the final height, and re-check every hit against the topo index (one record read; a mismatch drops the entry). On a
mainnet clone (loopback, 59 calls after the first, two interleaved A/B pairs) GetTxStatus of 1 settled txid went from
23.7 / 18.1 ms p50 to 1.0 / 0.9 ms and of 8 txids from 105 / 84 ms to 1.2 / 1.4 ms, same answers; simulator rpcload
(6 HTTP clients, GetTxStatus only): CPU per call 4,703 / 4,296 us -> 670 / 581 us. <= 16,384 entries. Series
`rpc_txstatus_final_cache_total{result=hit|miss|stale|stored}`, `rpc_txstatus_final_cache_flushes_total`.

Push events (r21, ws_tx_events.go): `DERO.Subscribe {"events":["TxPool"]}` adds a `TxPool` push
`{added, removed, pool_size, truncated}` whenever the mempool's txid set changed (checked every 1 s and at each block;
at most 256 txids per direction, `truncated` then says to re-read with `DERO.GetTxPool`; the first check after
subscribing takes the baseline only). Subscribe names are now `BlockInfo`, `MiniBlock`, `TxPool`. Series:
`rpc_watched_txids`, `rpc_tx_events_status_checks_total`, `rpc_tx_events_sent_total`.

Browser guard (r20, glue/httpguard, cmd/derod/rpc/ws_hardening.go `rpc_guard`): on a loopback `--rpc-bind` a request
whose `Host` is not this machine (loopback IP, `localhost`, `*.localhost`) gets HTTP 403 (DNS rebinding). A reverse
proxy that forwards another Host name must list it: `DERO_RPC_ALLOWED_HOSTS=node.lan,rpc.example` (comma list, ports
ignored; the miner's `/metrics` reads `DERO_METRICS_ALLOWED_HOSTS`). A request with a foreign `Origin` (a web page of
another site) may only open `/ws`; there it is limited like a remote client, with ALL foreign Origins sharing one
node-wide budget (64 websockets), and `DERO.GetPeerInfo` / `DERO.GetMiningOutcome` are refused. Browser extensions
and Electron/file:// apps send an Origin too; an operator who trusts one lists it exactly:
`DERO_RPC_ALLOWED_ORIGINS=chrome-extension://<id>,file://` (it is then treated as this machine). `null` is never
accepted there (r21): it is the Origin of every sandboxed iframe on the web. Cross-site websockets together hold at
most one of the two node-wide range slots (r21), so local explorers always get one. Refusals are counted
in `rpc_guard_refused_total{reason="host"|"origin"}`. Non-browser clients (wallets, miners, curl) are unaffected.
Call rate of cross-site websockets (r21, closes R-6; ws_foreign_rate.go): each foreign-Origin socket may make 20
weighted calls/s (burst 40), and the foreign sockets that arrive over loopback (pages in a browser on this machine)
together 200/s (burst 400); range reads cost 8, GetMiniBlocks / GetTxPoolDetail / GetTxStatus / WatchTx 4,
block/tx/balance/SC reads 2, anything else 1. REMOTE browser sockets (any request carrying an Origin of another host,
e.g. a web wallet on a public `--rpc-bind 0.0.0.0` node) are foreign too and get the per-socket limit, but not the
shared loopback bucket, so one remote client cannot starve the others (r21 merge). A refused call gets JSON-RPC
error `-32029` (the socket stays open) and is counted in `rpc_foreign_rate_limited_total`. Same-machine non-browser
sockets (no foreign Origin) have no call-rate limit and no per-call cost (they keep the shared method table). REMOTE
non-browser sockets and remote `/json_rpc` callers DO pay: the r23 remote call budget below (corrected in r35: this
paragraph said until r34 that they had no limit). From r35 the per-call weights of foreign sockets and remote keys are
one table (below), so a cross-site page pays at least what a remote key pays for every method. Foreign sockets together may hold at most 512 of the 4096 WatchTx watches, and any watch whose txid stays
`unknown` for 10 minutes ends with a last `TxStatus` push that lists it under `expired`.
Post-install check: `curl -s -o /dev/null -w '%{http_code}' -H 'Host: rebind.example' http://127.0.0.1:10102/metrics`
must print 403, and the same without the Host header 200.

Getwork job dispatch (r23, getwork_dispatch.go; port 10100, not JSON-RPC): template fetches are numbered in order
and a miner is never sent an older job after a newer one (two SendJobs overlap: the miniblock notification and the
10 ms dispatch loop; skips counted in `getwork_jobs_superseded_total`); the loop no longer resends a job the
notification already sent for the same miniblock count and height (not counted: until r27 this line named a
"coalesced jobs" counter that never existed in the source; sends are counted in `getwork_job_dispatch_total{reason}`); a new connection
gets its first job at once, only that connection (`getwork_first_jobs_total`). A miner that stops reading is closed by
nbio once its kernel and 32 KiB write buffers are full and a 100 ms write deadline passes (measured: after 1,801 jobs of
~330 bytes, about 10 minutes at the live 3.1 jobs/s); other miners are not delayed.

Typed errors and additive fields (r25, r25_rpcrobust.go; compat: every change is either an error where the call
used to panic or answer wrongly, or an additive JSON field that old clients ignore):

| Call | Before r25 | From r25 |
|---|---|---|
| GetEncryptedBalance / GetSC at a topoheight below `prunedheight` (GetInfo) | GetEncryptedBalance: -32098 `internal error: file does not exist` + an ERROR line with a stack; GetSC: status OK with the state of the prune point under the requested topoheight | `-32031 state not available: topoheight N is below pruned topoheight P`, refused before any read; one rate-limited `WARNING:` line per method per minute (no stack); `rpc_state_unavailable_total{method}`. Note: GetEncryptedBalance takes `topoheight` 0 (the JSON default when the field is omitted) as genesis: send `-1` for the tip |
| GetEncryptedBalance with an unparsable address | -32098 `internal error: ...` + ERROR + stack | `-32602 invalid address: ...`, `rpc_input_refused_total{method,kind="address"}` |
| GetEncryptedBalance / GetRandomAddress with an SCID whose first byte is 0x3a (`:`) | -32098 `internal error: Bucket cannot start with ':'` + ERROR + stack | `-32602 invalid scid: ...`, `kind="scid"` |
| NameToAddress whose stored value is not a key | nil dereference inside the recover (-32098, ERROR + stack) | `-32602 invalid name_value: ...` |
| GetBlockHeaderByHash for an unknown or pruned hash | no error, status `""`, an all-zero header (the handler shadowed its named `err`) | `-32032 block not found: <hash>`, `rpc_block_not_found_total{method}` |
| GetTransaction for a txid the node does not hold | status OK, `as_hex` `""`, `block_height` 0 (unchanged) | the same, plus `txs_status` (`in_chain` / `in_pool` / `not_found`, index-aligned with `txs`); `rpc_tx_not_found_total` |
| GetInfo | `total_supply` = CalcSupply(height) / 100000, unlabelled | unchanged value, plus `total_supply_basis`: the emission formula, not a count of coins (disclosure FX-N9) |

Typed answers from r26 (node-rpc; same compat rule):

| Call | Before r26 | From r26 |
|---|---|---|
| NameToAddress for a name nobody registered | -32098 `leaf not found: ...` (the raw store error, code of "operating environment" faults) | `-32032 name not found: <name>` (name echoed up to 64 bytes), `rpc_name_not_found_total`; other store errors unchanged |
| GetEncryptedBalance with `topoheight` left out, on a pruned node | (since r25) `-32031 ... topoheight 0 is below pruned topoheight P`: an omitted field is JSON 0 = genesis | unchanged, now pinned by a test; send `-1` for the tip |
| GetBlockHeadersRange / GetMiniBlocks / GetDifficultyHistory with a parameter name the method does not have (e.g. `start`/`end`) | ignored: the real fields decoded as 0, so the call read topoheight 0 | `-32602 invalid parameters` (jrpc2 strict fields; from r27 the text names the field, below). `{}` is still accepted |
| GetBlockHeadersRange / GetMiniBlocks (by topoheight) below `prunedheight` | -32098 `topoheight N: empty block` (no log line) or a block-not-found text | `-32031 state not available: topoheight N is below pruned topoheight P`, `rpc_state_unavailable_total{method}`; also for a topo record that names no block (pruned shape) |
| GetDifficultyHistory over pruned topoheights | a pruned record panicked in Load_Block_Difficulty (recovered: -32098 + ERROR + stack) | a window reaching below `prunedheight` is clipped to it; one ending below it is `-32031`; a pruned-shape record is skipped as a hole |
| GetRandomAddress decoy window | accounts unchanged over the last 5 topoheights, but only above topoheight 100 (on shorter chains every account, including ones that just mined or were just used as a ring member: wallet txs then failed `statement 0 verification failed` / `Invalid Nonce`) | the 5-topoheight window at every height, clamped at the prune point; mainnet answers are unchanged |

Typed answers from r27 (rpc-metrics, r27_rpcmetrics.go; same compat rule; codes unchanged, only texts and counters):

| Call | Before r27 | From r27 |
|---|---|---|
| Any method whose parameters do not decode (unknown name on the strict explorer methods, a wrong JSON type, an array) | `-32602 invalid parameters: [-32602] invalid parameters` (the code doubled into the text, no field named; jrpc2's handler wrapper drops the decoder text) | `-32602 invalid parameters: unknown field "start" (accepted: start_topoheight, end_topoheight)`, `... field topoheight: want uint64, got string`, `... want a JSON object, got array (accepted fields: ...)`; `data` = `{"field", "accepted"}`; `rpc_params_refused_total` |
| Every error response | counted per method only (`rpc_request_errors_total{method}`, no code) | also `rpc_error_responses_total{code}`: one series per listed code (-32700, -32600, -32601, -32602, -32603, -32098, -32097, -32096, -32029, -32030, -32031, -32032) and `other`, all present at 0 from the start |
| A JSON-RPC error body written by the HTTP layer before the bridge (405/415 shape refusal -32600, the abuse table's 429 -32029/-32030, an over-bound remote body -32602, a reserved `rpc.*` name on remote /json_rpc -32601) | counted only by its reason counter, never in `rpc_error_responses_total{code}` (r27 counted jrpc2's LogResponse only) | (r28) also `rpc_error_responses_total{code}`, once per answer (r28_rpcmetrics.go) |
| GetInfo pool counts | `tx_pool_size` counts mined txs until HouseKeeping purges them (stable height >= the tx's height) | (r28 B42) unchanged, plus additive `tx_pool_unmined`: the same list minus the txs of the recent blocks (the RecentlyMined window GetTxPool skips) |
| A topo record that names no block on a node with prune floor 0 | `-32031 ... topoheight N is below pruned topoheight 0` (false) | `-32031 state not available: the record at topoheight N names no block (pruned topoheight P)` whenever N >= P |
| NameToAddress echo of a long unknown name | cut at byte 64, possibly inside a multi-byte rune | cut on a rune boundary at or below byte 64, then `...` |
| GetEmissionAudit / GetMonetaryIntegrity / GetSupplyAudit after a recovered panic | `-32098 panic occured. stack trace r ...`, no ERROR line, not in `rpc_recovered_panics_total` | `-32098 internal error: ...`, ERROR + stack, counted, like every other handler |

/metrics metadata (r28): every family on the page has a `# HELP` line and, unless it is a VictoriaMetrics vmrange
histogram (not Prometheus le-buckets), a `# TYPE` line, written from `metrics/metric_registry.json` (name, type, unit,
area, help; generated and checked by `harness/intel/metric_registry.py`, embedded by `metrics/registry_r28.go`). Sample
lines are byte for byte as before; `DERO_METRICS_METADATA=0` writes the unannotated r27 page. A family not in the
registry is written without metadata and fails TestR28MetricsPageFullyRegistered.

First-event counters (`rpc_state_unavailable_total{method}`, `rpc_input_refused_total{method,kind}`,
`rpc_name_not_found_total`, `rpc_tx_not_found_total`, `rpc_block_not_found_total{method}`, `rpc_limited_total`, ...)
are registered at start (`rpc_counters_preregistered`), so 0 means "never happened" and absent means "not built in".
`dero_p2p_ban_list_entries` is the ban list now (persisted entries included); `p2p_bans_total` counts only the bans
made since the start, so it read 0 while the list held a ban loaded from disk.

The other `panic(err)` sites in these handlers are store or start-up invariants and keep the loud ERROR + stack
(audit: r25 rpcrobust evidence `b86_panic_audit.txt`). The wallet RPC server's `/json_rpc` (walletapi/rpcserver,
r25 B40) now accepts `application/json; charset=utf-8` and answers a wrong method or media type with a JSON-RPC
-32600 body (405 / 415), as derod's has since r24.

Changes r29–r31 (same compat rule: additive fields, typed refusals; no consensus effect):

| Call | Before | From |
|---|---|---|
| A body the jhttp bridge itself cannot serve (r29 B175) | a bare HTTP 500 text | a JSON-RPC error body, counted in `rpc_error_responses_total{code}` |
| DERO.Subscribe (r31 B280) | any number of event names | at most 16 names per call (`MAX_SUBSCRIBE_EVENTS`; the server knows 4); a longer list is -32602 before any lookup and counted in `rpc_param_bound_refused_total` |
| DERO.GetPeerInfo (r31 B269) | — | per peer `future_blocks` (its blocks refused as stamped in the future) and `future_skew_max_ms`; node-wide `p2p_future_blocks_total` and `p2p_future_block_skew_seconds` on /metrics, registered at start |
| wallet `scinvoke` (walletapi/rpcserver, r31) | an oversized SC argument set was refused only after the ring and proof work | refused first when it would not fit a transaction (`SCINVOKE_MAX_SCDATA` = the chain's `STARGATE_HE_MAX_TX_SIZE`) |
| /metrics (r31) | — | the `sc_*` smart-contract families (install, invoke, revert by reason, out-of-gas, recovered panics; exec time and gas histograms) and `tx_pool_refused_total{reason}`, registered in `metrics/metric_registry.json` |

Round 32 (2026-11-15): no derod or wallet RPC change (the Go diff of R32 touches only `cmd/gt-wallet`, a `cmd/simulator` flag and tests). `cmd/gt-wallet serve` runs the stock wallet RPC server on loopback for the game-theory playbooks. Two facts the playbooks depend on, read from the code: `DERO.GetSC` returns String variables hex-encoded (`rpc_dero_getsc.go:138`), and `DERO.GetGasEstimate` runs `sc_rpc` as given (`rpc_dero_estimategas.go:78`), so a caller adds the `SC_ACTION` / `SC_ID` arguments the wallet would add.

Round 32a (2026-11-16, node build +22102026.r32a): DERO.GetGasEstimate no longer prints to the derod console. The DVM simulator it runs traced every interpreted line whenever `--debug` was declared (docopt stores an absent flag as false; `dvm/sc.go`) and printed `sc execution error %!s(<nil>)` after every call (`dvm/simulator.go`); the trace now needs `--debug` true and the nil print is gone. The answer itself is unchanged (gascompute, gasstorage, status).

Round 33 (2026-11-17/18): no derod or wallet RPC change (the R33 Go diff is `cmd/dero-miner` — the `--game-tag` flag — and DVM tests). The gt_pool contract and its playbooks rely on three read-only facts: `DERO.GetBlock` returns the block's bytes as `blob` (the contract hashes them with `SHA3256(HEXDECODE(...))`), `DERO.GetSC` lists every stored key (the pool's own `pr<h>` proven heights, read by `pool_audit.py`), and `DERO.GetBlockHeadersRange` gives the per-block `fees` that the chain audit's mining split needs.

Round 34 (2026-11-18, rpc-wallet workstream; non-consensus, no `rpc/` package change). The R32 note above that
`DERO.GetGasEstimate` "runs `sc_rpc` as given" is superseded by the first rows of this table.

| method | before r34 | r34 |
|---|---|---|
| DERO.GetGasEstimate `scid` | `sc_rpc` ran as given | without `SC_ACTION` in `sc_rpc`, the `SC_ACTION`=call and `SC_ID` arguments the wallet adds are added (their bytes are storage gas); with `SC_ACTION` present nothing is added |
| DERO.GetGasEstimate install | only `sc_rpc` was charged | `SC_ACTION`=install and `SC_CODE` are charged, as the install tx carries them |
| DERO.GetGasEstimate `fees` | ignored | `fees` > 0 is the storage-gas limit, as on chain (capped at 20,000); 0 = no limit, as before |
| DERO.GetGasEstimate `ringsize` | the signer was kept | `ringsize` > 2 runs with no signer, as on chain; 0 (unknown) keeps the given signer |
| DERO.GetGasEstimate height | `BLOCK_HEIGHT()` = the tip's topoheight | the tip height + 1, the first block that can include the tx |
| DERO.GetGasEstimate revert | `Discarded knowingly` only | `Discarded knowingly (entrypoint E, line N, gascompute G, gasstorage S)`; the error's `data` is `{reason, entrypoint, line, gascompute, gasstorage}` (`line` 0 = not located). The line comes from a replay of the refused call on a fresh snapshot with the entrypoint's RETURN lines marked; a contract that uses `RANDOM()` can make the replay diverge (best effort). Code stays -32098 |
| DERO.GetGasEstimate DVM panic | the message carried a goroutine stack | the stack is logged at V(1) and cut; a storage/compute gas panic is named `Insufficient Storage Gas` / `Insufficient Gas` |
| DERO.GetGasEstimate two burns to one SCID, or a burn followed by a plain payment of the same SCID (r34c) | the burns were summed; a later payment was ignored | -32602 `invalid transfers`: the chain credits the BurnValue of the last payload per SCID, so a later payment credits 0 (chain rule unchanged, disclosed only) |
| DERO.GetGasEstimate state read failure | status OK, 0/0 gas | an error |
| DERO.GetGasEstimate `TXID()` / `RANDOM()` | – | unchanged: a simulated call sees `TXID()` = the SCID (pinned, dvm/r34_integration_test.go) and a fresh random block id, so `RANDOM()` differs from the chain's; none of the six gt contracts uses either |
| DERO.GetGasEstimate jump to an empty line (DVM-S1, r34c) | the simulation never returned: one core per request, for ever | -32602 `invalid sc_code` (install) or `invalid scid` (call of an installed contract) before simulating, counted in `rpc_estimate_dvms1_refused_total`; disclosure note gametheory/research/r34/dvm-s1-disclosure.md (the chain-side fix needs a hard fork) |
| DERO.GetGasEstimate run time (r34c) | unbounded | a simulation past `DERO_ESTIMATE_DEADLINE_MS` (default 5000, clamped 100..60000) answers -32098 `simulated call exceeded the ... estimate deadline` (`rpc_estimate_deadline_total`); its goroutine keeps running (gauge `rpc_estimate_runaway`); while 4 are still running every estimate is refused at once (`rpc_estimate_capacity_refused_total`) |
| DERO.GetGasEstimate revert-line replay (r34c) | ran on every refusal | node-wide budget 4/s, burst 8, one at a time; when it is spent `line` is 0, the gas figures are unchanged (`rpc_estimate_replay_skipped_total`) |
| DERO.GetGasEstimate gas panic text (r34c) | `Recovered in function Insufficient Storage Gas` | `Insufficient Storage Gas` (the wrapper's words are cut) |
| DERO.GetGasEstimate revert `data` and `line` (R34 close) | an encoding failure of `data`, or a line number past 64 bits, was dropped silently | the message still carries every field and `data` is omitted; an unparsable line is `line not located` (0) |
| any method, remote answer above 64 KiB (r34c) | the flat method weight | one extra bucket token per KiB past 64 KiB, charged after the answer on the remote /json_rpc and websocket paths (`rpc_response_bytes_tokens_total`); the answer is unchanged, loopback pays nothing. r35: on websockets this charge (and the r23 scoring of websocket error replies) never ran before r35, because the context jrpc2 gives LogResponse carries no server, so the socket was not found; each socket now puts its record into its request contexts. The charge is a debit (above) |
| DERO.GetSC / store read failure counter (r34c) | – | each failed read is counted in `rpc_state_read_failed_total{method="GetSC"}` |
| DERO.GetSC `scid` not 64 hex digits | status OK, empty contract (the zero hash) | -32602 `invalid scid`; an unknown 64-hex SCID still answers OK |
| DERO.GetSC `installed` | – | `true` when the SC tree holds a code key at the served topoheight; `false` for an unknown SCID (status OK kept) |
| DERO.GetSC store read failure | status OK with an empty or partial result | an error `state read failed (...)` |

New opt-in DERO.GetSC parameters (with `variables: true` only; without them the answer is unchanged):

- `keysprefix` (string): only string-keyed variables whose key starts with it; uint64 keys and `balances` are left out.
- `limit` (int, 1..10000): at most this many entries (string keys, uint64 keys and balances together) per answer.
  When more exist the answer carries `nextcursor`.
- `cursor` (string): a `nextcursor` from an earlier answer (`topoheight:hexkey`). The listing resumes after that key
  at the cursor's topoheight; a different `topoheight` in the same request, or a key no longer in the tree, is -32602.

```
curl -s -H 'Content-Type: application/json' http://127.0.0.1:10102/json_rpc \
  -d '{"jsonrpc":"2.0","id":1,"method":"DERO.GetSC","params":{"scid":"<64 hex>","variables":true,"keysprefix":"pr","limit":100}}'
```

Wallet RPC (walletapi/rpcserver, r34):

| method | before r34 | r34 |
|---|---|---|
| `transfer`, `scinvoke` send failure | both sends failed and the txid of the unsent tx was answered with no error | an error naming the attempts; a txid only for a tx the daemon accepted |
| `transfer`, `scinvoke` with an SC install or call: `preflight` (bool, default true) | – | the call first runs in the daemon's simulator (`DERO.GetGasEstimate`, burns only, never a destination; the signer only for ring 2). A failure there is refused before any ring or proof work, and so is a built tx whose fee is below the call's storage gas (the chain uses the fee as the storage-gas limit, then reverts and keeps the fee). `"preflight": false` skips the check. Plain transfers are unchanged |
| `transfer`, `scinvoke`: `idempotency_key` (string, at most 128 chars, optional) | a client retry after a timeout built a second tx | a repeat of the same request with the same key within 1 h answers the first txid and builds nothing; the same key with other params is refused. Only accepted sends are recorded (in memory, per wallet process) |
| every handler, recovered panic | the error carried the goroutine stack | `internal error in <method> (id <hex>)`; the stack is in the wallet log |
| `transfer`: amounts | Amount+Burn summed unchecked | an overflowing sum is refused before any ring or proof work |
| `transfer`, `scinvoke`: two burns to one SCID, or a burn followed by a plain payment of the same SCID (r34c) | built and sent; the chain credits only the last payload's burn per SCID (a later payment credits 0), every burn leaves the balance | refused before any ring or proof work (walletapi TransferPayload0, burns_distinct) |

Remote call budget (r23-r35; rpc_abuse.go, r24_rpcws.go, r34c_response_cost.go, r35_rpc_cost.go). Every non-loopback
caller key (an IPv4 address, or an IPv6 /64) has a token bucket: rate 200 weighted calls/s (`DERO_RPC_REMOTE_RATE`),
burst 2000 (`DERO_RPC_REMOTE_BURST`); a key not yet trusted (seen for 10 min AND 64 served calls) holds at most a
quarter of the burst (500), and untrusted keys also draw on their /24 (IPv6 /48) aggregate, whose bucket is 8x a key's.
A call naming many txids or SC keys pays 1 extra token per 8 items. An answer above 64 KiB pays 1 token per KiB past
64 KiB, as a DEBIT after the answer (r35: until r35 a cost above the tokens held was refused and nothing deducted, so a
1.8 MB GetSC was free for a fresh key): the bucket may go down to 4 bursts below zero and the key's next calls wait
(`rpc_response_bytes_tokens_total` counts the tokens taken). Cross-site sockets over loopback pay the same byte debit on
their socket and node buckets (`rpc_response_bytes_tokens_foreign_total`). A GetSC page also pays 1 token per 64 tree
entries it iterated without answering them (resume skip, `keysprefix` filter; `rpc_getsc_scan_tokens_total`); a resume
of the page this node just answered continues from a cached cursor and scans nothing (8 cursors, 60 s;
`rpc_getsc_cursor_cache_hits_total`). Refusal: `-32029` `rate limited` with `data.retry_after_ms` (HTTP 429 +
`Retry-After` on `/json_rpc`). Behaviour score (halves every 60 s): unknown method 5, invalid params/request or parse
error 3, other handler error 0.5, refused call 1; 100 bans the key for 30 s, doubling per repeat to 1 h (`-32030`
`temporarily banned`, the websocket is closed); an aggregate is banned at 400. Weights per call (one table for remote
keys and foreign sockets; any other method, and an unknown name, costs 1):

| Method | Weight |
|---|---|
| DERO.GetGasEstimate, getgasestimate | 16 |
| DERO.GetBlockHeadersRange, DERO.GetDifficultyHistory | 8 |
| DERO.GetSupplyAudit | 8 |
| DERO.GetRandomAddress, getrandomaddress | 8 |
| DERO.SendRawTransaction, sendrawtransaction | 4 |
| DERO.SubmitBlock, submitblock | 4 |
| DERO.GetMiniBlocks, DERO.GetConsensusStats, DERO.GetTxPoolDetail, DERO.GetTxStatus, DERO.WatchTx | 4 |
| DERO.GetBlockTemplate, getblocktemplate | 2 |
| DERO.GetFeeEstimate | 2 |
| DERO.GetBlock, getblock, DERO.GetTransaction, gettransactions, DERO.GetEncryptedBalance, getencryptedbalance, DERO.GetSC, getsc | 2 |

Estimate capacity (r35, r34_estimate_guard.go): every GetGasEstimate simulation, running or abandoned past its
deadline, holds one of 4 reservations, taken atomically before it starts (until r35 the cap was checked at entry and
counted only after a deadline fired, so concurrent callers could pass it together). Remote and cross-site callers hold
at most NumCPU/4 of them and never the last one, so a local wallet always finds one; a caller refused only because the
reservations are held by running simulations gets `-32029` `estimate busy` with `retry_after_ms`
(`rpc_estimate_busy_refused_total`, gauge `rpc_estimate_reserved`). Remote `/json_rpc` calls run on their own bridge
server (r35), so they no longer take the NumCPU handler slots of local `/json_rpc` callers.

Error text (r35, r35_rpc_privacy.go): the error a remote or cross-site caller receives keeps its code and `data`, but
an absolute path in its text becomes `<path>`, an IP address `<addr>`, and a recovered goroutine stack is cut
(`rpc_remote_error_sanitized_total`); GetSC's per-key `NOT AVAILABLE err: ...` values are cleaned the same way. Local
callers get the full text. A SendRawTransaction refusal that carries a verifier stack ("Stack Trace ...") ends where
the stack begins, for every caller (`rpc_reply_stack_cut_total`; the stack is logged on the node at V(1)).

R36 (no new methods; registry r36 `new_rpc_methods` {}):
- **Strict parameters** (`strict_hash_r36.go`, B298 / B154). Before the decode, a request is refused with `-32602`
  naming the field (`rpc_strict_param_refused_total`) when it has:
  - a hash that is not exactly 64 hex digits;
  - a malformed string hash on GetBlock, GetBlockHeaderByHash or GetTransaction (it used to map to the zero hash);
  - an unknown rpc.Argument datatype letter.

  A well-formed request is served as before (TestR36StrictHashParamsRefused).
- **DERO.GetGasEstimate** (`r36_estimate_unregistered.go`) first runs the call once on a read-only snapshot and reads
  the transfers it would make. A transfer to an unregistered destination, or own-asset transfers whose sum wraps, is
  refused (`rpc_input_refused_total{method="GetGasEstimate",kind="transfer"}`). It used to answer a recovered panic.
  On chain the same transaction behaves as before (TestR36EstimateRefusesUnregisteredDest).
- **GetEmissionAudit** also accepts the partial-SC verdict as consistent (B33).

<!-- doc-current-through: r36 -->

Example:

```
curl -s -H 'Content-Type: application/json' http://127.0.0.1:10102/json_rpc \
  -d '{"jsonrpc":"2.0","id":1,"method":"DERO.GetMiniBlocks","params":{"topoheight":7806000}}'
```
