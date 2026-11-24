<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 infra-go: review of the non-DVM Go packages the game-theory operation uses

Scope: walletapi/, rpc/, cmd/ (derod, dero-wallet-cli, dero-miner incl. gametag.go, gt-wallet), config/, metrics/,
transaction/, glue/. I looked hardest at the paths the game uses: wallet `transfer`/`scinvoke`, DERO.GetSC,
GetGasEstimate, SendRawTransaction, GetRandomAddress, gt-wallet, and the `--game-tag` miner path.

Base: ~/derohe-Release151 @ 758b9097 (read only). Work clone:
<scratch>/r34/clones/infra-go,
branch `r34-infra-go`, commit c487e3d3. The patch is
<scratch>/r34/infra-go/0001-r34-infra-go-INF-G1-transfer-answers-only-accepted-t.patch.
All evidence files are in <scratch>/r34/infra-go/.

## Consensus classification

`harness/consensus_guard.py:23-24` guards these prefixes: blockchain/, dvm/, transaction/, cryptography/, block/,
astrobwt/, pow/, premine/, config/, proof/, rpc/. The three changes I made touch only walletapi/rpcserver,
cmd/derod/rpc and cmd/gt-wallet. `python3 -I harness/consensus_guard.py --base 758b9097` printed:
"consensus guard: PASS (0 consensus-package file(s) changed vs 758b9097)" (guard.json). All items below are
NON-CONSENSUS unless marked otherwise. None changes what a node accepts, executes or stores.

## Measurements and checks

All live calls went read-only to <node-ip>:10102 at the tip.
- GetInfo: height 7,922,812, version `3.6.0-153.DEROHE.STARGATE+22102026.r32a`, testnet false.
- GetSC on an unknown SCID (`abab…ab`, code+variables) returned `{"balance":0,"code":"","status":"OK"}`
  (getsc_unknown.json).
- GetSC for the name service `00…01` with `variables:true` returned HTTP 200, 1,836,327 bytes in 0.106 s, with
  22,688 string keys (getsc_ns_vars.json). The remote call cost is a flat 2 tokens (`ws_foreign_rate.go:68`).
- GetRandomAddress over 5 calls: 0.015–0.023 s (randaddr_times.txt).
- `go vet` over all the listed packages found one issue: `cmd/derod/main.go:1205: unreachable code`, an upstream
  `return` after an infinite loop that does no harm (vet.txt). staticcheck/govulncheck are not installed, so they
  were NOT RUN.
- Tests on the clone:
  - `go test ./walletapi/rpcserver`: ok, 5.6 s.
  - `go test ./cmd/derod/rpc`: ok, 29.3 s.
  - `go test ./cmd/gt-wallet`: 6/6 PASS.
  - The new R34 tests also pass under `-race`.
- Mutation checks:
  - INF-G1: making the helper return `"unsent", nil` on failure makes the tests FAIL (mut_g1.txt).
  - INF-G2: forcing `installed` to true makes the tests FAIL (mut_g2.txt).

## Items

### INF-G1 (IMPLEMENTED, P1): wallet `transfer`/`scinvoke` reported an unsent txid as success
- Defect: in `walletapi/rpcserver/rpc_transfer.go:81-96` the loop builds and sends up to twice. It then answers
  `result.TXID = tx.GetHash()` and `return result, nil` even when both `SendTransaction` calls failed. The error is
  dropped and the txid names a transaction no daemon accepted.
  - The code has been there since upstream Testnet Release35/39 (git log -L).
  - `ScInvoke` returns `Transfer(ctx, tp)` (rpc_scinvoke.go), so every game SC call is affected.
  - The playbooks then wait on that txid until LOST_S and resend (`playbooks/gt_cycle.py:213-231`). This costs
    time, records a phantom txid, and makes the audit trail wrong.
- Fix: a new `build_and_send(build, send, tries)` helper returns a txid only for a transaction whose send answered
  nil. Otherwise it returns the last send error, wrapped with the number of attempts. A build error still returns at
  once. The built and sent bytes are unchanged.
- Tests: `walletapi/rpcserver/r34_transfer_send_test.go`, three tests covering both sends failing, the second send
  accepted, and a build error.

### INF-G2 (IMPLEMENTED, P2): GetSC cannot tell an unknown SCID from an empty contract
- Measured live: an unknown SCID answers status OK, balance 0 and code "", which is what an installed but empty
  contract answers.
- The game audit tools read only `stringkeys`/`balance`, so a typo or wrong SCID looks like "no state / drained":
  - `harness/gametheory/pool_audit.py:33`
  - `harness/gametheory/cycle_audit.py:152`
  - `harness/gametheory/pool_census.py:45`
  - `harness/gametheory/audit_tasks.py:101`
- Fix in `cmd/derod/rpc/rpc_dero_getsc.go`: the handler now returns `GetSC_Installed_Result`, which embeds
  `rpc.GetSC_Result` and adds `"installed": bool`. The value comes from one extra `sc_data_tree.Get(dvm.SC_Code_Key(scid))`.
  - The rpc package (guarded) is untouched.
  - Old clients that decode into `rpc.GetSC_Result` (for example `cmd/explorer/explorerlib/explorerlib.go:672`)
    ignore the new field. The test checks this through the real method table.
- Test: `cmd/derod/rpc/r34_getsc_installed_test.go`. On the simulator the name service reports installed=true and
  an unknown SCID installed=false with status OK.
- Follow-up (not done here): the gametheory audit scripts should assert `installed` once a derod with this change
  is installed. That needs a user restart.

### INF-G3 (IMPLEMENTED, P2): gt-wallet network and registration guards
- (a) `checkDaemon` decides "mainnet" from the port alone (`cmd/gt-wallet/main.go:108-121`). A mainnet node
  reached on another port, such as a tunnel or second bind, passes with `--testnet`. New `checkDaemonNetwork` calls
  DERO.GetInfo, sends no params (derod -32602 rule, r27 B132), and requires `testnet` to equal `--testnet`. It fails
  closed when the call does not answer or the field is missing. It runs for register/serve/balance.
  - Behaviour change: `serve` now needs the daemon to answer at start. The playbooks start the daemon first
    (gt_cycle.py:296-298 passes `--testnet` or `--mainnet-confirm`), and the simulator answers testnet=true
    (`rpc_dero_getinfo.go:86-88`).
- (b) `isRegistered` treated every error as "not registered". A down or rate-limited daemon therefore started the
  2^24-try PoW grind and then a send. New `registered()` returns:
  - (true, nil) when the call answers;
  - (false, nil) only on "Account Unregistered" (`errormsg/errormsg.go:38`);
  - an error otherwise.
- (c) `daemonCall` omits params when they are nil and caps the reply at 8 MiB.
- Tests: `cmd/gt-wallet/main_test.go`, two new tests plus the updated r32 test.

### INF-G4 (PROPOSAL, P2, NON-CONSENSUS): GetSC `variables:true` cost is not proportional to the work
- `sc_keys()` (`cmd/derod/rpc/param_bounds.go:57`) counts only the named keys. A full-tree scan
  (`rpc_dero_getsc.go:111`) costs the flat method weight of 2.
- Measured: one ~200-byte request returns 1.8 MB and takes 0.106 s of node time on the name service.
- Proposal: for remote and cross-site callers only, charge `item_cost(scanned)` after the scan through the existing
  `rpc_abuse.charge`, or cap remote scans and add a cursor. Loopback stays free.
- Status r34c (GT-B55): IMPLEMENTED. The charge is by answer size, so it also covers every other method with a large
  answer. Past 64 KiB, a remote answer costs one bucket token per KiB, charged after the answer through
  `rpc_abuse.charge` on the remote /json_rpc and websocket paths (`cmd/derod/rpc/r34c_response_cost.go`). The cursor
  (DVM-I9 `limit` / `nextcursor`) was already in r34. Tests: `TestR34cResponseCostCharged`,
  `TestR34cRemoteLargeAnswerPaysBytes`. The websocket half (observe_ws) has no test of its own.

### INF-G5 (PROPOSAL, P1, playbooks; cross-ref): non-idempotent wallet writes are retried blindly
- `playbooks/gtlib.py:190` (`rpc_call`, retries=6 on URLError/Timeout) is used for wallet `transfer`
  (`gt_cycle.py:218`, plus an 8-try loop there, and `gt_playbook.py:116,275,301`).
- A client timeout while the wallet is still working queues a second `transfer`; the wallet handler serialises on
  `lock`.
- A second tx built from the same balance state should not be minable, because of the duplicate proof-nonce checks
  at `blockchain/blockchain.go:745-756` and `miner_block.go:276`. The exact nonce derivation is UNVERIFIED.
- A retry that runs after the first tx is mined would be a second, valid payment.
- Proposal: `retries=1` for wallet write methods, and before any resend check `GetTransfers` or `GetTransferbyTXID`
  and the pool. Python is outside this Go item, so it is listed for the playbooks owner.

### INF-G6 (PROPOSAL, P3): store errors are masked as Status OK
- `rpc_dero_getsc.go:226` and `rpc_dero_estimategas.go:88` set `err = nil` after a failed
  `Topo_store.Read`/`LoadSnapshot`/`GetTree`. A failed tip read then answers OK with zero gas or an empty SC.
- Proposal: return a typed error (as r25 B85 did for pruned topoheights). This changes error behaviour for a
  store-fault path only.
- Status: the error was done in r34 (`state_read_error`). r34c (GT-B55) adds the counter
  `rpc_state_read_failed_total{method}` (`TestR34cStateReadFailedCounted`).

### INF-G7 (PROPOSAL, P3): wallet RPC errors carry full goroutine stacks
- `fmt.Errorf("panic occured. stack trace %s", debug.Stack())` appears in rpc_transfer.go, rpc_scinvoke.go:52,
  rpc_getbalance.go, rpc_gettransfers.go and five more handlers. Any authenticated or loopback caller gets build paths
  and internal state.
- Proposal: log the stack at V(1) and return a fixed error with an id.

### INF-G8 (PROPOSAL, P3): wallet-side checked sum for amount+burn
- `walletapi/wallet_transfer.go:156` adds `Amount + Burn` per SCID in uint64 with no overflow check before the
  "Insufficent funds" comparison.
- Proposal: a checked add that refuses an overflowing request before any ring or proof work. Client-side
  fail-early only; consensus verification is unchanged. No further detail is given here (range-proof disclosure
  rule).

### INF-G9 (PROPOSAL, P3): walletapi prints to stdout
- `wallet_transfer.go:244,283,309,373` use `fmt.Printf`. In `gt-wallet serve`, stdout carries the start JSON line
  the playbooks parse.
- Proposal: route these through `logger`.

### INF-G10 (NOTE, P3): `--game-tag` reduces per-thread nonce randomness
- miner.go:953-955 copies 12 random bytes into 36..47. The tag then overwrites 32..39 (gametag.go:42-45), the
  counter writes 43..46 and the tid writes 47.
- Random bytes left: 7 without the tag, 3 (40..42) with it.
- Collisions need the same job, tag, tid, counter and 24 random bits. That matters only for several machines mining
  under one tag.
- Proposal: document it, or mix a per-host salt into bytes 40..42. No consensus effect: nothing in the daemon reads
  Flags (grep: only rpc_dero_explorer.go:392 copies it).
- GPU is already excluded (miner.go:322-326).

### INF-G11 (NOTE): areas checked with nothing new found
- Wallet RPC auth / Origin / Host / Content-Type / header-timeout guards (walletapi/rpcserver origin_guard.go,
  r25_content_type.go, http_timeouts.go).
- /metrics and pprof bind policy (node_metrics.go:172, websocket_server.go:254-272).
- SendRawTransaction prechecks (txprecheck/txpolicy/txcanon).
- GetRandomAddress canonical-key filter.
- These were all hardened in earlier rounds.

## UNVERIFIED
- The exact proof-nonce derivation behind INF-G5's same-state duplicate protection.
- staticcheck/govulncheck: not installed, not run.
- I did not check whether third-party explorers depend on GetSC's exact key set. The field is additive.
