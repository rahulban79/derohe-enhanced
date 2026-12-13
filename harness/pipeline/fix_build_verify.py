#!/usr/bin/env python3
"""fix_build_verify.py — the whole fix → build → verify → install → re-project pipeline, as one tracked run.

Every stage appends one JSON event to harness/loop/runs/pipeline_<ts>.jsonl and the run ends with
harness/loop/PIPELINE_LAST.json. A stage that fails its quality check stops the run before anything is
installed, so bin/ only ever receives binaries that passed every stage before INSTALL.

  S1 guard     consensus_guard: changed consensus-package lines are logging-only
  S2 format    gofmt on the files this round owns; go vet shows no finding absent from the base
  r31 B252c    --stage-cache (opt-in): S1 and S2 reuse an identical earlier PASS, keyed by sha256(HEAD, the work tree's
               git tree id incl. untracked files via a temp index, the stage argv, the Go env subset, go version); a hit
               is a PASS event with cached=true naming the key and the prior record; no other stage is cached
  S3a flaky    (R20) the tests THIS change adds (git diff vs --new-tests-base, plus untracked *_test.go) run -race
               -count=3: 3/3 failures stop the run; 1-2/3 are FLAKY, recorded separately (flaky.json) and do not
               stop it — a timing test that flakes on the live mining box must be told apart from a real failure
  S3 test      the new unit tests, then the full p2p + blockchain packages
  S3s sound    (R23b) every test harness/loop/SOUNDNESS_CLAIMS.json names as the backing of a soundness-page claim
               (the HF3 replay, the table/TXID tests, the emission auditor, txcanon, txprecheck) runs once (the
               !race-only simulator test without -race) and harness/loop/SOUNDNESS_LAST.json records each test's status
               with a sha256 fingerprint of its test file and the claim's watch files; gate G22 accepts a PASS only
               while those files are unchanged. --soundness-only runs S1 + S3s alone. A failing soundness test FAILS.
  r27b         before S3b and S3c a resource preflight (harness/intel/resource_intel.py) records its decision; S3c's
               `go test -race` gets -p from it (HOLD: serial, never skipped; timeout scaled) — rft §5 resource hygiene.
  S3k kats     (R20) the stand-alone harness KATs (harness/kat/test_*.py) BEFORE build/install, so a broken intel
               tool stops the run before bin/ changes (before R20 they ran only in S7, after install)
  S4 build     derod, dero-miner, dero-wallet-cli into bin/.staging; version + flags checked
  S4b miner    the staged miner's --bench, gated on HASHES PER CPU-SECOND (wall ratios on this shared box are not
               predictive, r18): descriptor beats SA-IS; staged >= 0.93 x installed; and the split mode's CPU side
               (--bench --gpu-mode=split: sort-only on CPU-prepared stage-1 texts, the GPU is never touched) beats a
               full CPU hash per CPU-second. The GPU side of split is NOT benched here (the live gpu_split_server
               owns the GPU); its live staged H/s is read from miner_intel's newest snapshot and recorded. Every bench
               runs under --benchlock <file> (fcntl lock shared with benchlock.py); R21: without one S4b FAILS unless
               --no-benchlock says so (r20's S4b ran unlocked, "lock": "none", next to other agents' benches).
               R21 LIKE FOR LIKE: staged vs installed run with the SAME --sort, and each run's sorter is read back from
               its 'suffix sort' line; r20 compared the installed --sort=descriptor (the Go port) with the staged
               --sort=auto (native C) and recorded x1.654 for what an interleaved A/B measured at x1.04.
  S4c gpu      (R22) the GPU side of split, like for like, when the Swift server CHANGED since its recorded build
               (sha256 of gpu-miner-poc/gpu_split_server.swift vs its BUILD_STAMPS line): opt-in with --gpu-bench, which
               builds the staged server (xcrun swiftc -O into bin/.staging), proves it bit-exact (TestRealGPUBitExact,
               256-nonce batches) and A/Bs it against a copy of the installed server with TestGPUCapacity (512-nonce
               command buffers, --gpu-max 50, interleaved, 3 rounds) under the bench lock and harness/intel/gpu_watch.py
               (exit 99 = the live GPU split was disturbed: FAIL and stop). A changed server without --gpu-bench FAILS
               unless --no-gpu-bench says so on purpose; an unchanged one is SKIP (recorded). Contended GPU: only the
               interleaved staged/installed RATIO is judged (>= 0.93), never an absolute rate.
  R23 S4b/S4c CONTENTION: a read-only process census (harness/intel/contention.py, names only) is taken before and
               after each A/B. On a contended box (foreign processes take more cores than the miner's --cpu-max budget and
               derod leave) a ratio is not evidence of a gain or a regression: the A/B is REFUSED (status REFUSED, the
               correctness checks — lock, bit-exactness, a printed rate, the sorter line, a disturbed GPU — still FAIL).
               REFUSED stops the run unless --contended-ok says to go on (recorded); gate G20 refuses a PASS/FAIL ratio
               verdict whose census says contended. S4c with --gpu-bench on an UNCHANGED server is a self-A/B (the staged
               build of the same source vs the installed binary): bit-exact, rates > 0, and the ratio inside
               [0.93, 1/0.93] — the band the gate needs the bench's own noise to fit — so the GPU path is exercised every
               round; --gpu-bench-only runs S4c alone. r30 (miner track ACTIVE, rft §0.3): --miner-bench-only runs S4b alone
               on the staged build, so the quiet-window runner (harness/pipeline/quiet_window.py, B236) re-runs S4b and
               S4c as stages of their own with the live miner stopped; a full run benches them as before.
  r24 PAUSED   while harness/round.json rounds[current].tracks.miner == 'paused' (artifacts/dero-rft.md §0.3; the user
               paused the miner track and runs no miner) S4b and S4c record PAUSED, citing §0.3, instead of benching —
               but only when no miner source (cmd/dero-miner, astrobwt, gpu-miner-poc) changed since the round's
               new_tests_base: a miner change while paused still needs its A/B and the stage runs exactly as before.
               S7 accepts a PAUSED gate row only for G17/G18/G21 while paused (kit/roundtracks.py). With the track
               'active' or absent nothing changes. S3/S3b: a failure of a test that harness/loop/KNOWN_TEST_FAILURES.json
               lists as FLAKY (with its measured evidence) is re-run -count=3; it is recorded as known-flaky only if
               at least 2 of the 3 re-runs pass without a race, otherwise it FAILS as before (B21).
  S5 shadow    the NEW derod on an APFS clone of the live datadir, on loopback ports, syncing only from the live
               node (--add-exclusive-node=127.0.0.1:11011);
               wherever both report the same topoheight their balance-tree root (treehash) and block hash must
               be equal — the new binary computes the same chain, not just compiles
  S6 install   back up the running binaries once, then rename the staged ones over bin/* (the running derod
               keeps its old inode; the operator restarts it when ready)
  S7 project   miners → page → report → index → KATs + mutations → gates

  S3b's go_mutate also compares every mutation package's FULL test run with the base (--baseline): failures red on
  both are recorded as upstream in the gomut record, failures only here stop the run.

  python3 harness/pipeline/fix_build_verify.py [--shadow-seconds 1200] [--no-install] [--project-only [--keep-going] [--no-regen]]
                                               [--new-tests-base <rev>]   (r23c: default from harness/round.json)
"""
import argparse, contextlib, datetime, fcntl, hashlib, importlib.util, json, os, re, shutil, signal, subprocess, sys, tempfile, threading, time, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
HARNESS = HERE.parent
AFTER_BUILD_KATS = ('test_src_arch_page_r33.py',)   # r33: KATs of a page that S7 rebuilds late (see the S7 step list)
ROOT = HARNESS.parent
BIN = ROOT / 'bin'
STAGE = BIN / '.staging'
LIVE_DATA = Path.home() / 'dero-data/mainnet'
LIVE_RPC = 'http://127.0.0.1:10102/json_rpc'
SHADOW_RPC = 'http://127.0.0.1:40102/json_rpc'   # R34e: 20102/20100/21011 are node 2's (harness/gametheory/node2_check.py)
OWNED = ['p2p/object_errors.go', 'p2p/object_errors_test.go', 'p2p/connection_pool.go', 'p2p/chain_sync.go',
         'blockchain/sc_revert_log.go', 'blockchain/sc_revert_log_test.go', 'blockchain/transaction_execute.go',
         'astrobwt/astrobwtv3/pow.go', 'astrobwt/astrobwtv3/gpu_bridge.go', 'cmd/dero-miner/miner.go',
         'cmd/dero-miner/gpu_worker.go', 'cmd/dero-miner/fastsort.go', 'cmd/dero-miner/fastsort_test.go',
         'cmd/dero-miner/thread_darwin.go', 'cmd/dero-miner/dsa/dsa.go', 'cmd/dero-miner/dsa/verify.go',
         'cmd/dero-miner/dsa/dsa_test.go', 'cmd/dero-miner/stats.go', 'cmd/dero-miner/stats_test.go',
         'p2p/penalty.go', 'p2p/hardening_test.go', 'p2p/chunk_server.go', 'cmd/derod/rpc/hashrate_estimate_test.go',
         'cmd/derod/rpc/rpc_dero_getblocktemplate.go', 'cmd/derod/rpc/rpc_dero_getinfo.go',
         'cmd/dero-miner/astropair/bench_test.go',
         'cmd/dero-miner/astropair/gen_sha.go',
         'cmd/dero-miner/astropair/gen_stage.go',
         'cmd/dero-miner/astropair/generate.go',
         'cmd/dero-miner/astropair/pair.go',
         'cmd/dero-miner/astropair/pair_test.go',
         'cmd/dero-miner/astropair/sha.go',
         'cmd/dero-miner/astropair/sha_arm64.go',
         'cmd/dero-miner/astropair/sha_generic.go',
         'cmd/dero-miner/astropair/sha_other.go',
         'cmd/dero-miner/astropair/stage_gen.go',
         'cmd/dero-miner/astropair/stage_support.go',
         'cmd/dero-miner/astropair/stagegen_lib.go',
         'cmd/dero-miner/dsac/dsac.go',
         'cmd/dero-miner/dsac/dsac_other.go',
         'cmd/dero-miner/dsac/dsac_test.go',
         'cmd/dero-miner/pairhash.go',
         'cmd/dero-miner/pairhash_test.go',
         'cmd/dero-miner/gpu_stale_test.go',
         'cmd/derod/rpc/rpc_dero_getsyncinfo.go',
         'cmd/dero-miner/outcome.go',
         'cmd/dero-miner/outcome_test.go',
         'cmd/dero-miner/mine_threads_test.go',
         'cmd/derod/rpc/template_refresh_test.go',
         'cmd/derod/rpc/mining_outcome.go',
         'cmd/derod/rpc/mining_outcome_test.go',
         'p2p/first_relay.go',
         'p2p/first_relay_test.go',
         'p2p/own_broadcast.go',
         'p2p/own_broadcast_test.go',
         'p2p/peer_list_counts_test.go',
         'p2p/propagation_test.go',
         'p2p/rpc_cbor_codec.go',
         'p2p/v2_offences.go',
         'p2p/v2_offences_test.go',
         'p2p/peer_pool.go',
         'p2p/controller.go',
         # Round 18 merge
         'p2p/diversity.go', 'p2p/diversity_test.go', 'p2p/sync_pipeline.go', 'p2p/sync_pipeline_test.go',
         'p2p/kcp_tune_test.go', 'p2p/peer_backoff_test.go', 'p2p/first_relay_persist_test.go', 'p2p/atomic_fields_test.go',
         'p2p/codec_perf_test.go', 'p2p/latency_sort_bench_test.go', 'p2p/rpc_handshake.go', 'p2p/rpc_notifications.go',
         'p2p/common.go', 'p2p/chain_bootstrap.go',
         'cmd/derod/main.go', 'cmd/derod/dummy_test.go', 'cmd/derod/rpc/bind_policy.go', 'cmd/derod/rpc/bind_policy_test.go',
         'cmd/derod/rpc/rpc_dero_getsupplyaudit.go', 'cmd/derod/rpc/rpc_dero_getsupplyaudit_test.go',
         'cmd/derod/rpc/job_message_test.go', 'cmd/derod/rpc/websocket_getwork_server.go', 'cmd/derod/rpc/websocket_server.go',
         'cmd/dero-miner/cpurate.go', 'cmd/dero-miner/cpurate_test.go', 'cmd/dero-miner/cputime_unix.go',
         'cmd/dero-miner/cputime_windows.go', 'cmd/dero-miner/gpu_split.go', 'cmd/dero-miner/gpu_split_test.go',
         'cmd/dero-miner/gpu_worker_test.go', 'cmd/dero-miner/astropair/split.go',
         'cmd/dero-miner/gsplit/engine.go', 'cmd/dero-miner/gsplit/engine_test.go', 'cmd/dero-miner/gsplit/harness_test.go',
         'cmd/dero-miner/gsplit/shm_darwin.go', 'cmd/dero-miner/gsplit/shm_other.go',
         'cmd/r18kcpbench/main.go', 'cmd/r18udpdelay/main.go', 'cmd/dero-wallet-cli/main.go',
         'glue/rwc/limit.go', 'glue/rwc/rwc.go', 'glue/rwc/rwc_limit_test.go',
         'walletapi/rpcserver/origin_guard.go', 'walletapi/rpcserver/origin_guard_test.go',
         'walletapi/rpcserver/rpc_websocket_server.go', 'walletapi/rpcserver/install_sc_limit_test.go',
         'walletapi/xswd/xswd.go', 'metrics/diskusage.go', 'metrics/diskusage_js.go',
         # Round 19 harness
         'cmd/dero-miner/splitbench.go', 'cmd/dero-miner/splitbench_test.go',
         # Round 19 merge (every Go file the combined patch adds or changes)
         'cmd/dero-miner/metrics.go', 'cmd/dero-miner/metrics_test.go', 'cmd/dero-wallet-cli/dummy_test.go',
         'cmd/dero-wallet-cli/redact_test.go', 'cmd/derod/private_file_test.go',
         'cmd/derod/rpc/getwork_session_test.go', 'cmd/derod/rpc/nat_hint_test.go', 'cmd/derod/rpc/node_metrics.go',
         'cmd/derod/rpc/node_metrics_test.go', 'cmd/derod/rpc/notify_fanout_test.go',
         'cmd/derod/rpc/registration_cache.go', 'cmd/derod/rpc/registration_cache_test.go',
         'cmd/derod/rpc/rpc_dero_explorer.go', 'cmd/derod/rpc/rpc_dero_explorer_test.go',
         'cmd/derod/rpc/rpc_dero_getencryptedbalance.go', 'cmd/derod/rpc/supply_audit_cache_test.go',
         'cmd/derod/rpc/ws_hardening.go', 'cmd/derod/rpc/ws_hardening_test.go', 'cmd/derod/shutdown_test.go',
         'cmd/explorer/explorerlib/explorerlib.go', 'cmd/explorer/explorerlib/hardening.go',
         'cmd/explorer/explorerlib/hardening_test.go', 'cmd/simulator/simulator.go',
         'cmd/simulator/txflow_load_test.go', 'cmd/simulator/wallets.go', 'config/version.go',
         'glue/rwc/rwc_write_test.go', 'glue/rwc/rwc_write_timeout_test.go', 'p2p/bans.go',
         'p2p/bootstrap_pipeline.go', 'p2p/bootstrap_pipeline_test.go', 'p2p/call.go', 'p2p/fuzz_decoders_test.go',
         'p2p/inbound_guard_test.go', 'p2p/nat/manager.go', 'p2p/nat/nat_test.go', 'p2p/nat/pmp.go',
         'p2p/nat/upnp.go', 'p2p/netlayers.go', 'p2p/netlayers_test.go', 'p2p/ntp_correction_test.go',
         'p2p/peer_info.go', 'p2p/peer_info_test.go', 'p2p/seed_backoff.go', 'p2p/seed_backoff_test.go',
         'p2p/sync_continue.go', 'p2p/sync_continue_test.go', 'p2p/timecheck.go', 'p2p/tx_flow.go',
         'p2p/tx_flow_test.go', 'tools/dashboard/embed.go', 'tools/dashboard/embed_test.go',
         'walletapi/balance_decoder.go', 'walletapi/balance_decoder_test.go', 'walletapi/daemon_communication.go',
         'walletapi/r19_wallet_test.go', 'walletapi/ring_fetch.go', 'walletapi/ring_fetch_test.go',
         'walletapi/rpcserver/gettransfers_paged_test.go', 'walletapi/rpcserver/rpc_gettransfers.go',
         'walletapi/sync_bench_test.go', 'walletapi/sync_cache.go', 'walletapi/wallet.go',
         'walletapi/wallet_disk.go', 'walletapi/wallet_memory.go', 'walletapi/wallet_transfer.go',
         'walletapi/xswd/r19_security_test.go', 'walletapi/xswd/xswd_bind_test.go',
         # Round 20 (rpcwallet)
         'walletapi/sync_prefetch.go', 'walletapi/sync_prefetch_test.go', 'walletapi/rpcserver/http_timeouts.go',
         'walletapi/rpcserver/http_timeouts_test.go',
         'cmd/derod/rpc/rpc_dero_gettxstatus.go', 'cmd/derod/rpc/tx_status_test.go', 'metrics/metrics.go',
         'metrics/kcp_metrics_test.go',
         # Round 20 merge: the ONE miner log implementation (forensics minerlog.go; replaces rpcwallet log_file.go,
         # harness logrotate.go and cpuminer rotate_log)
         'cmd/dero-miner/minerlog.go', 'cmd/dero-miner/minerlog_test.go',
         # Round 20 merge (every other Go file the combined patch adds or changes)
         'cmd/dero-miner/crashlog_go123.go', 'cmd/dero-miner/crashlog_old.go', 'cmd/dero-miner/getwork_conn.go',
         'cmd/dero-miner/gsplit/kernel_source_test.go', 'cmd/dero-miner/metrics_guard_test.go',
         'cmd/derod/log_rotation.go', 'cmd/derod/log_rotation_test.go', 'cmd/derod/rpc/fuzz_params_test.go',
         'cmd/derod/rpc/getwork_presence.go', 'cmd/derod/rpc/getwork_presence_test.go',
         'cmd/derod/rpc/rpc_guard_test.go', 'globals/globals.go', 'glue/httpguard/httpguard.go',
         'glue/httpguard/httpguard_test.go', 'metrics/process_darwin.go', 'metrics/process_other.go',
         'metrics/storage_metrics.go', 'metrics/storage_metrics_test.go', 'p2p/compact_block.go',
         'p2p/compact_block_test.go', 'p2p/nat/fuzz_nat_test.go', 'p2p/persist.go', 'p2p/persist_r20_test.go',
         'p2p/r20_security_test.go', 'p2p/tls_policy.go', 'p2p/traffic.go', 'p2p/traffic_test.go', 'p2p/tx_ask.go',
         'p2p/tx_ask_test.go',
         # Round 21 rpcws: foreign-websocket call rate (R-6), WatchTx/TxPool pushes, once-per-job getwork frame,
         # wallet sync wakes on the Height push
         'cmd/derod/rpc/ws_foreign_rate.go', 'cmd/derod/rpc/ws_tx_events.go', 'cmd/derod/rpc/job_frame.go',
         'cmd/derod/rpc/r21_rpcws_test.go', 'walletapi/sync_wake.go',
         'walletapi/sync_wake_test.go',
         # Round 21 merge (every other Go file the combined patch adds or changes)
         'cmd/dero-miner/cgoyield.go', 'cmd/dero-miner/cgoyield_test.go', 'cmd/dero-miner/fdlimits.go',
         'cmd/dero-miner/fdlimits_test.go', 'cmd/dero-miner/gpu_stamp.go', 'cmd/dero-miner/gpu_stamp_test.go',
         'cmd/dero-miner/gsplit/busy.go', 'cmd/dero-miner/gsplit/busy_test.go',
         'cmd/dero-miner/gsplit/footprint_real_test.go', 'cmd/dero-miner/gsplit/overhead_test.go',
         'cmd/dero-miner/gsplit/shm_darwin_test.go', 'cmd/dero-miner/gsplit/yield_exp_test.go',
         'cmd/dero-miner/job_guard.go', 'cmd/dero-miner/job_guard_test.go', 'cmd/dero-miner/pidalive_unix.go',
         'cmd/dero-miner/pidalive_windows.go', 'cmd/dero-miner/runledger.go', 'cmd/dero-miner/runledger_test.go',
         'cmd/dero-wallet-cli/fileverify_test.go', 'cmd/dero-wallet-cli/prompt.go', 'cmd/derod/prune_preflight.go',
         'cmd/derod/prune_preflight_test.go', 'metrics/process_darwin_test.go', 'p2p/counter_registry.go',
         'p2p/counter_registry_test.go', 'p2p/frame_budget_test.go', 'p2p/grey_quarantine.go',
         'p2p/grey_quarantine_test.go', 'p2p/metrics_preregister.go', 'p2p/metrics_preregister_test.go',
         'p2p/tx_known.go', 'p2p/tx_known_test.go', 'p2p/unrequested_tx_test.go',
         # Round 22 merge (every Go file the combined patch adds or changes)
         'cmd/dero-miner/dsac/prof_test.go', 'cmd/dero-miner/dutytune.go', 'cmd/dero-miner/dutytune_test.go',
         'cmd/dero-miner/fuzz_r22_test.go', 'cmd/dero-miner/gsplit/cpumax_sim_test.go',
         'cmd/dero-miner/gsplit/duty.go', 'cmd/dero-miner/gsplit/duty_test.go',
         'cmd/dero-miner/gsplit/splitpipe_r22_test.go', 'cmd/dero-miner/job_guard_r22_test.go',
         'cmd/dero-miner/metrics_r22_test.go', 'cmd/dero-miner/powtarget.go', 'cmd/dero-miner/powtarget_test.go',
         'cmd/derod/rpc/fuzz_r22_test.go', 'cmd/derod/rpc/r22_canonical_key_test.go',
         'cmd/derod/rpc/rpc_dero_getrandomaddress.go', 'cmd/derod/rpc/rpc_dero_gettransactions.go',
         'cmd/derod/rpc/rpc_dero_sendrawtransaction.go', 'cmd/derod/rpc/tx_result_cache.go',
         'cmd/derod/rpc/tx_result_cache_test.go', 'cmd/simulator/rpcload_test.go',
         'cryptography/bn256/r22_decode_audit_test.go', 'cryptography/crypto/r22_decode_fuzz_test.go',
         'glue/txcanon/txcanon.go', 'glue/txcanon/txcanon_test.go', 'p2p/inv_budget.go', 'p2p/nat/probe.go',
         'p2p/nat/probe_live_test.go', 'p2p/nat/probe_test.go', 'p2p/r22_relay_admit_test.go',
         'p2p/r22_security_test.go', 'p2p/stuck_peer.go', 'p2p/stuck_peer_test.go',
         'proof/r22_payment_proof_test.go', 'rpc/r22_address_fuzz_test.go', 'walletapi/cipher.go',
         'walletapi/r22_cipher_test.go', 'walletapi/r22_multi_payload_test.go', 'walletapi/r22_ring_order_test.go',
         'walletapi/r22_signature_test.go', 'walletapi/r22m_ring_space_test.go', 'walletapi/transaction_build.go',
         # Round 23 merge (every Go file the combined patch adds or changes)
         'cmd/dero-miner/contention.go', 'cmd/dero-miner/contention_test.go', 'cmd/dero-miner/cpurate_test.go',
         'cmd/dero-miner/dutytune.go', 'cmd/dero-miner/dutytune_r23_test.go', 'cmd/dero-miner/dutytune_test.go',
         'cmd/dero-miner/gpu_split.go', 'cmd/dero-miner/job_latency.go', 'cmd/dero-miner/job_latency_test.go',
         'cmd/dero-miner/metrics.go', 'cmd/dero-miner/miner.go', 'cmd/dero-miner/qos_contention_test.go',
         'cmd/dero-miner/runledger.go', 'cmd/dero-miner/runledger_test.go', 'cmd/derod/rpc/emission_audit.go',
         'cmd/derod/rpc/emission_audit_test.go', 'cmd/derod/rpc/getwork_dispatch.go',
         'cmd/derod/rpc/getwork_dispatch_test.go', 'cmd/derod/rpc/getwork_fanout_test.go',
         'cmd/derod/rpc/getwork_guard.go', 'cmd/derod/rpc/getwork_presence.go', 'cmd/derod/rpc/getwork_tls.go',
         'cmd/derod/rpc/getwork_tls_test.go', 'cmd/derod/rpc/job_dispatch.go',
         'cmd/derod/rpc/job_dispatch_sim_test.go', 'cmd/derod/rpc/job_dispatch_test.go',
         'cmd/derod/rpc/r22_canonical_key_test.go', 'cmd/derod/rpc/r23_finality_fee_test.go',
         'cmd/derod/rpc/r23_merge_test.go', 'cmd/derod/rpc/r23_precheck_wired_test.go',
         'cmd/derod/rpc/r23_security_test.go', 'cmd/derod/rpc/race_flag_off_test.go',
         'cmd/derod/rpc/race_flag_on_test.go', 'cmd/derod/rpc/rpc_abuse.go',
         'cmd/derod/rpc/rpc_dero_getfeeestimate.go', 'cmd/derod/rpc/rpc_dero_gettxstatus.go',
         'cmd/derod/rpc/rpc_dero_sendrawtransaction.go', 'cmd/derod/rpc/websocket_getwork_server.go',
         'cmd/derod/rpc/websocket_server.go', 'cmd/derod/rpc/ws_foreign_rate.go', 'cmd/derod/rpc/ws_hardening.go',
         'cmd/derod/rpc/ws_tx_events.go', 'cmd/simulator/rpcload_test.go', 'config/version.go',
         'dvm/r23_external_transfer_test.go', 'dvm/r23_hash_gas_bench_test.go', 'glue/emission/emission.go',
         'glue/emission/emission_test.go', 'glue/txcanon/r23_entry_census_test.go', 'glue/txcanon/r23_fuzz_test.go',
         'glue/txcanon/r23_observe_test.go', 'glue/txcanon/r23_race_off_test.go', 'glue/txcanon/r23_race_on_test.go',
         'glue/txcanon/txcanon.go', 'glue/txprecheck/txprecheck.go', 'glue/txprecheck/txprecheck_test.go',
         'p2p/chain_sync.go', 'p2p/controller.go', 'p2p/counter_registry.go', 'p2p/diversity.go',
         'p2p/object_errors.go', 'p2p/r23_block_tx_observe_test.go', 'p2p/r23_cert_serial_test.go',
         'p2p/r23_precheck_test.go', 'p2p/rpc_notifications.go', 'p2p/stuck_peer.go', 'p2p/stuck_peer_test.go',
         'p2p/tx_flow.go', 'tools/emission-audit/cpu_unix.go', 'tools/emission-audit/cpu_windows.go',
         'tools/emission-audit/main.go', 'walletapi/daemon_client_lock.go', 'walletapi/daemon_communication.go',
         'walletapi/daemon_connectivity.go', 'walletapi/daemon_connectivity_loop.go',
         'walletapi/daemon_connectivity_wasm.go', 'walletapi/mnemonics/r23_fuzz_test.go',
         'walletapi/payment_proof_verify.go', 'walletapi/r23_integrated_port_test.go',
         'walletapi/r23_payment_proof_test.go', 'walletapi/r23_proof_fuzz_test.go',
         'walletapi/r23_reconnect_test.go', 'walletapi/r23_seed_test.go', 'walletapi/wallet.go',
         'walletapi/wallet_transfer.go',
         # Round 23b soundness (archive audit, HF3 forensic report, audited-emission series, replay tests)
         'cmd/derod/rpc/r23b_emission_series_test.go', 'glue/emission/archive.go', 'glue/emission/hf3.go',
         'glue/emission/r23b_archive_test.go', 'glue/emission/series.go', 'tools/emission-audit/modes.go',
         'walletapi/r23b_soundness_test.go',
         # Round 23b merge (every other Go file the combined patch adds or changes)
         'cmd/dero-miner/cpushare.go', 'cmd/dero-miner/cpushare_test.go', 'cmd/dero-miner/phase_duty.go',
         'cmd/dero-miner/phase_duty_test.go', 'cmd/derod/rpc/getwork_absence.go',
         'cmd/derod/rpc/getwork_absence_test.go', 'cmd/derod/rpc/monetary_integrity.go',
         'cmd/derod/rpc/r23b_cert_serial_test.go', 'cmd/derod/rpc/r23b_emission_reorg_flows_test.go',
         'cmd/derod/rpc/r23b_rpcws_test.go', 'cmd/derod/rpc/r23b_security_test.go',
         'cmd/derod/rpc/reorg_events.go', 'cmd/derod/rpc/tx_status_final_cache.go',
         'glue/txcanon/r23b_registration_test.go', 'glue/txprecheck/window.go',
         'glue/txprecheck/window_test.go', 'p2p/hf3_parity.go', 'p2p/r23b_hf3_parity_test.go',
         'p2p/r23b_sync_height_gate_test.go', 'p2p/r23b_window_test.go', 'p2p/sync_height_gate.go',
         'tools/launchd/main.go', 'tools/launchd/main_test.go', 'walletapi/r23b_window_consensus_test.go']
BINARIES = {'derod': './cmd/derod', 'dero-miner': './cmd/dero-miner', 'dero-wallet-cli': './cmd/dero-wallet-cli'}
NEW_TESTS = {'./p2p/': 'TestClassifyCallError|TestIsTxOnly|TestTxFetchFailureBudget|TestEmptyReply|TestCallFailureLogLevels'
                       '|TestVerifyHandshakeNeverPanics|TestAvgOffsetAllZeroDoesNotPanic|TestWriteJSONAtomic'
                       '|TestStampConnectedRefreshesOnlyConnectedPeers|TestConcurrentUpdateIsRaceFree|TestExitRemovesOnlyItself'
                       '|TestReadDataFrameGrowsWithData|TestPenaltyDecayEscalationAndExemption|TestHeavyCaps|TestCallTimesOut'
                       '|TestV2BanEscalates|TestUnknownTipSkipsVerification|TestV2OffencesSurviveRestart|TestV2OffencesForgetAfterAWeek'
                       '|TestV2OffencesBadFile|TestPeerListCounts|TestIsPublic|TestDialAddress|TestFirstRelayRankingAndHalving'
                       '|TestGetPeerListKeepsDisconnectedWhitelisted|TestRetention|TestFindPeerPrefersFirstRelay'
                       '|TestSummarizeAcks|TestOwnAckTrackerReportsOnceRegardlessOfOrder|TestOwnAckTrackerConcurrent'
                       '|TestWriteRequestIsOneWriteAndByteIdentical|TestWriteResponseIsOneWriteAndByteIdentical'
                       '|TestCoalescedFramesDecodeWithUpstreamReader|TestKCPSegmentsPerMiniblockRequest'
                       '|TestMiniblockAckMetricSeparatesOwnFromRelay|TestMiniblockDeliveryStatsOrdersByFirstDeliveries'
                       # Round 18 merge: net sync, security, forensics, typed atomics, codec, fixes A-D
                       '|TestFetchPipelinedOrderAndBatching|TestFetchPipelinedOverlaps|TestFetchPipelinedStopsOnErrors'
                       '|TestSyncBatchFitsFrame|TestPrewarmPow|TestPrewarmPowRejectsNonConsensusCount'
                       '|TestPrewarmPowBoundedConcurrency|TestSyncSizeTrackerShape|TestFetchPipelinedAdaptsToLargeBlocks'
                       '|TestTunedKCPRoundTrip|TestNetgroup|TestGossipAddressAcceptable|TestGreyTableCaps|TestOutboundDiversity'
                       '|TestOutboundDiversityOwnPendingDialExcluded|TestINVBounds|TestNotifyINVOversizedRejected'
                       '|TestTxVerificationFailureClassification|TestChainSyncPenalizesInvalidTx|TestFailBackoffCapped'
                       '|TestHandshakeFailureBacksOffAndPurgesGreyOnly|TestFirstRelayPersistRoundTrip'
                       '|TestFirstRelayLoadRejectsStaleAndGarbage|TestFailureReason|TestOwnAckTrackerCarriesReasons'
                       '|TestSortByLatencyOrderAndConcurrency|TestPingCountIsSharedSafely|TestConnectionAtomicFieldsAligned'
                       '|TestAppendFrameByteIdentical'
                       # Round 19 merge
                       '|TestFetchSectionsOrdered|TestFetchSectionsOverlap|TestFetchSectionsStopsAtFirstError'
                       '|TestSectionsRebuildTreeExactly|TestSectionCheckRejectsForeignKeys'
                       '|TestBootstrapTopoPrefillMatchesLoop|TestBootstrapTopoPrefillFallsBack'
                       '|TestBootstrapDepthWithinPeerCap|TestBootstrapFallsBackToDepth1AfterFailure'
                       '|TestPipelinedTimeoutCoversQueue|TestFetchSectionsBufferBound'
                       '|TestApplySectionRejectsBeforeWriting|TestBootstrapCallSitesCheckSections'
                       '|TestDeserializeTxPanicBecomesError|TestInboundHandshakeDeadlineEndsReflection'
                       '|TestInboundHonestPeerOutlivesHandshakeDeadline|TestAdmitInboundChecksBanBeforeToken'
                       '|TestPenaltyScope|TestPenaltyBanCoversIPv6Slash64|TestInboundHandshakeUsesDefaultProfile'
                       '|TestAcceptInboundRefusesBannedBeforeToken|TestChunkedBlockUndecodableTxPenalized'
                       '|TestKCPMTUPerFamily|TestIPv6ClampedSessionRoundTrip|TestDSCPMarkingAcceptedBySockets'
                       '|TestAdvertisedPortFollowsNATMapping|TestNATModeParsing'
                       '|TestNonBanListEntryIsNotReportedBanned|TestKCPWireSizeIPv6'
                       '|TestNTPCorrectionResistsForgedAnswers|TestPeerInfosOnlyActiveAndOrdered'
                       '|TestV2OffendersSeenWindow|TestUnlistedSeedHandshakeFailureBacksOff'
                       '|TestListedPeerFailureUsesPeerListNotUnlisted|TestUnlistedBackoffBounded'
                       '|TestHandshakeAcceptedClearsUnlistedBackoff|TestSyncShouldContinue'
                       '|TestTxInflightCollapsesConcurrentAdmissions|TestTxInflightKeyIsBytesNotTxid'
                       '|TestTxInflightPanicIsNotSuccess|TestTxInflightSettledWaitsForAdmission'
                       '|TestLocalTxRebroadcastPolicy|TestRebroadcastTreatsRelayedLikeLocal'
                       '|TestRebroadcastNeedsEligiblePeer|TestRebroadcastJitter|TestTxInflightSettledZeroBudget'
                       # Round 20 merge
                       '|TestCompactBlockTxsKeepsHashOrder|TestTryCompactOnceAndOnlyOnSuccess|TestPersistSyncsDirAfterRename'
                       '|TestSweepStaleTmp|TestAdmitInboundPerNetgroupBucket|TestAdmitInboundNetgroupCap'
                       '|TestInboundGroupCapScales|TestGroupLimitersBounded|TestP2PTLSMinVersion|TestClockOffsetPublishIsAtomic'
                       '|TestRelayDialHonoursBackoff|TestStickyDialTargetsSkipBackingOff|TestPrewarmWorkersEnvClampAndSeconds'
                       '|TestCodecTrafficCounted|TestTrafficWiredOnBothPaths|TestTxAskReplayLiveFailureBursts'
                       '|TestTxAskHoldExpires|TestTxAskBounded|TestTxsToFetchAsksOncePerPeer',
             './blockchain/': 'TestZeroSigner|TestRecoverKeeps',
             './cmd/derod/rpc/': 'TestForeignCostWeights|TestForeignAssignerOnlyForForeign|TestForeignWebsocketRateLimited|TestWatchTxLifecycle|TestWatchTxBounds|TestWatchTxSkippedClientKeepsChange|TestWatchTxChecksEachTxidOnce|TestTxPoolEvents|TestJobFrameByteIdentical|TestFillNonceDiffers|TestTxEventsLoopExits|TestClassifySync|TestResolveFate|TestShouldHoldJobs|TestReachability|TestRecordSubmissionAndOutcome'
                                 '|TestHashrateEstimateClipsToUptime|TestRefreshDue|TestResolveFateSlotsFull'
                                 '|TestSubmittedMsMatchesSeconds'
                                 '|TestPprofAllowed|TestAuditSCBalances|TestJobMessageByteIdentical'
                       # Round 19 merge
                       '|TestRegistrationLookupOncePerTopo|TestNeedsRegistrationCheck|TestJobTargetsRaceFree'
                       '|TestVerifyDoesNotBlockJobDispatch|TestResolveFateFinalLostIsBlockRace'
                       '|TestRecordSubmissionKeepsFinalAndBuilt|TestNATHint|TestRPCMetricsUnknownMethodsBounded'
                       '|TestRPCMetricsKnownMethodLabelled|TestRPCMetricsHTTPBridgeCounted|TestRPCMethodLabel'
                       '|TestMetricsAllowed|TestWriteNodeMetrics|TestMetricsHandlerWithoutChain'
                       '|TestWSHandlerDropsClientThatNeverReads|TestRegistrationCacheMatchesSearch'
                       '|TestRegistrationCacheHitCost|TestRegistrationCacheEarlierBoundary'
                       '|TestRegistrationCacheBounded|TestRegistrationCacheDropsUnregistered|TestClampTopoRange'
                       '|TestMiniblockTimeReconstruction|TestClassifyFingerprint|TestDifficultySummary'
                       '|TestRangeSlotHonoursContext|TestR19MethodsOnSimulatorChain|TestTxPoolEntryRegistration'
                       '|TestPeerInfoGate|TestTxPoolDetailLimitsAndSlot|TestSupplyAuditSingleFlightAndCache'
                       '|TestSupplyAuditCachedPerTopo|TestSupplyAuditFailureNotCached'
                       '|TestSupplyAuditWaiterHonoursContext|TestAuditSCBalancesStopsOnCancel|TestSlowHeaderIsCut'
                       '|TestWebsocketSubscribeAndHeaderTimeout|TestSubscribeOverHTTPIsRejected'
                       '|TestStalledClientDoesNotBlockPushes|TestIPLimiter|TestRemoteBatchLimitSparesLoopback'
                       '|TestHTTPMetricsAndUnknownMethods|TestResponseSizeMatchesMarshal|TestHealthHTTPCode'
                       '|TestHandlerPerIPLimits|TestPushBusyFlags'
                       # Round 20 (rpcwallet)
                       '|TestTxStatusClassification|TestTxStatusLimits'
                       # Round 20 merge (forensics presence log, security guard; FuzzRPCParams runs its seeds)
                       '|TestPresenceEvent|TestGetworkRegisterUnregister|TestRecordShareStampsLastShare'
                       '|TestPresenceLogRateLimited|TestRPCGuardRefusesRebindingHost|TestRPCGuardCrossSiteWebsocket'
                       '|TestRemoteIPForeignOrigin|TestRPCGuardAllowedOrigins|FuzzRPCParams',
             './cmd/derod/': 'TestMemProfileRate|TestCloseOnceIdempotent'
                       # Round 19 merge
                       '|TestApplyContentionProfiling|TestWritePrivateFile|TestExitOnSignalClosesConsole'
                       '|TestExitSignalsIncludeSIGTERM'
                       # Round 20 merge (storageops log rotation flags, security private files)
                       '|TestLogRotationDefaultsMatchUpstream|TestLogRotationFlags|TestLogRotationRejectsUnbounded'
                       '|TestUsageParsesLiveCommandLine|TestCreatePrivateFile',
             './glue/rwc/': 'TestDefaultReadIsUnlimited|TestNewLimitedRejectsOversizedMessage|TestNewLimitedPassesNormalRequest'
                            '|TestMaxMessageSizeFitsLargestSubmitBlock'
                       # Round 19 merge
                       '|TestWriteHandlesShortWrites|TestWriteTimeoutReleasesStuckPeer|TestNoWriteTimeoutByDefault',
             './walletapi/rpcserver/': 'TestUnauthenticatedWalletRPCOriginGuard|TestAuthenticatedWalletRPCUnchanged'
                                       '|TestBindIsLoopback|TestInstallSCBodyLimited'
                                       # Round 19 merge
                                       '|TestPageEntries'
                       # Round 20 (rpcwallet)
                       '|TestWalletServerCutsSlowHeader|TestWalletRPCServerUsesTimeouts',
             # TestRealGPUBitExact (Metal) and TestHarnessAB/TestGPUCapacity (GSPLIT_HARNESS=1) are never run here
             './cmd/dero-miner/gsplit/': 'TestLayout|TestSelfTestBitExact|TestSelfTestRejectsFaultyGPU|TestMiningBitExact'
                                         '|TestStaleBatchesDropped|TestRuntimeFaultsDisable|TestTransientGPUFailuresRetried'
                                         '|TestServerExitRespawns|TestPersistentCommandFailuresRespawn'
                                         '|TestRespawnRetriesFailedStarts|TestRespawnSelfTestMismatchDisables|TestRespawnBackoff'
                       # Round 19 merge
                       '|TestRestagedBatchNotClaimableUntilReady|TestRegimeCounters|TestTransientAuditFaultRespawns|TestAuditFaultStrikes'
                       # Round 20 merge (cpuminer backlog regime signal, gpukernels source invariants)
                       '|TestRegimeBacklogSplit|TestCPUBacklogCurrentBatch|TestSplitServerKernelInvariants',
             './cmd/dero-miner/dsa/': 'TestHashEquivalence|TestAgainstNaive|TestVerifyRejectsWrongArrays|TestFreshScratchTail',
             './cmd/dero-miner/': 'TestInstallFastSortSelfTest|TestVerifiedSortDisablesBrokenSorter'
                                  '|TestSessionCounterSurvivesReconnect|TestNWFromJob|TestSorterForModes'
                                  '|TestInstallPairSelfTest|TestHashPairPanicFallsBack|TestShareLikelyStale'
                                  '|TestBenchDoesNotTouchTheLiveLog|TestShouldLockMiningThread|TestUnlockedThreadsBitExact'
                                  '|TestLedgerHashIsDerodsHash|TestLedgerAttributesOrphansPerSource|TestLedgerIsBounded'
                                  '|TestOutcomeAddress|TestFetchOutcome|TestExpectation'
                                  # Round 18 merge: bench H/cpu-s, gpu split, GPU worker respawn (fake server, no Metal)
                                  '|TestCPURateString|TestProcessCPUTimeAdvances|TestCPUMaxMessageBench'
                                  '|TestParseSplitGeom|TestSplitNextAndStale|TestSplitFoundGuards'
                                  '|TestGPUWorkerRestartsDeadServer|TestGPUWorkerDisablesOnMismatch'
                                  '|TestGPUWorkerDisablesOnMismatchAfterRestart|TestGPUBackoff'
                                  # Round 19: split-mode CPU-side bench (no GPU)
                                  '|TestSplitBenchSortsCorrectly|TestSplitBenchChargesDeclinedSorts|TestSplitBenchNeedsPairedHashing'
                       # Round 19 merge
                       '|TestSplitFieldsRegimeSignal|TestMetricsBindAllowed|TestWriteMinerMetrics'
                       '|TestMetricsServerLoopback|TestCloseOnceTwice|TestExitOnSignalRepeated'
                       '|TestSplitBenchDispatch|TestSetSplitCopiesRegimeCounters'
                       # Round 20 merge: miner log (append + size rotation, 0600), exit signals, getwork read deadline
                       '|TestMinerLogKeepsPreviousRun|TestMinerLogRotatesBySize|TestMinerLogFullFileRotatedAtStart'
                       '|TestMinerExitSignalsIncludeSIGHUP|TestMinerExitSignalsKeepNohup|TestReadJobTimesOutOnSilentDaemon'
                       '|TestMinerLogIsPrivate|TestMinerLogReopensAfterFailedOpen|TestOpenLogBenchKeepsLiveLog'
                       '|TestMetricsServerHostOriginGuard',
             './cmd/dero-miner/dsac/': 'TestBitExactVsGoDSA|TestSynthetic|TestHashEquivalence|TestConcurrent'
                       # Round 19 merge
                       '|TestBitExactFresh2048',
             './cmd/dero-miner/astropair/': 'TestBitExact|TestSHA|TestPanicProducesNoHash|TestStageIsCurrent|TestAsmIsCurrent',
             # Round 19 merge
             './cmd/dero-wallet-cli/': 'Test_Creation_Password|Test_XSWD_Allow_Remote_Flag|TestRedactedArgumentsHideSecrets'
                       '|TestStartupArgumentsLineRedacted|TestWalletLogIsPrivate',
             # Round 19 merge
             './cmd/explorer/explorerlib/': 'TestHardenHeadersAndBodyCap|TestHTTPServerHasTimeouts|TestPageCacheSharesRendersAndExpires',
             # Round 19 merge
             './p2p/nat/': 'TestNATPMPMapRenewUnmap|TestPCPMapRenewUsesSameNonceAndUnmaps'
                       '|TestRepliesForOtherRequestsAreIgnored|TestPCPOnNATPMPOnlyGatewayReportsUnsupported'
                       '|TestNoGatewayFailsFast|TestManagerAutoFallsBackRenewsAndUnmapsOnStop'
                       '|TestManagerRetriesAfterFailure|TestWarningForNonPublicExternal|TestRenewInterval'
                       '|TestParseGatewayOutputs|TestUPnPDiscoverMapUnmap|TestUPnPPermanentOnlyAndConflict'
                       '|TestUPnPRefusesForeignURLs|TestValidMode|TestZZStopDuringSlowEstablishLeaksMapping'
                       '|TestUPnPLocationMustBeResponder'
                       # Round 20 merge: fuzz seeds
                       '|FuzzGatewayReplies|FuzzSSDPReply|FuzzUPnPResponses',
             # Round 19 merge
             './tools/dashboard/': 'TestDashboardSelfContained',
             # Round 19 merge
             './walletapi/': 'TestSyncWakesOnHeight|TestSyncWaitBounds|TestSyncWakeWired|Test_Lookup_Matches_Reference|Test_Lookup_SingleWorker|Test_Save_Wallet_Atomic'
                       '|Test_Save_Wallet_Failure_Keeps_Old_File|Test_Open_Removes_Stale_Temp'
                       '|Test_Stale_Temp_Glob_Metachars|Test_Save_Wallet_Rename_Failure_Keeps_Old_File'
                       '|Test_Backup_Copy_Never_Truncates_Linked_Wallet|Test_Create_Random_Wires_Disk'
                       '|Test_Close_Stops_SyncLoop_And_Scrubs|Test_Sync_Run_State|Test_Decode_Cache_Same_Result'
                       '|Test_TransferMatches|Test_Show_Transfers_Filters'
                       '|TestFetchOrderedOverlapsBoundedAndKeepsFirstError'
                       # Round 20 (rpcwallet)
                       '|TestDiscoverLeavesMatchesSerial|TestDiscoverLeavesBoundsInFlight|TestPrefetchWindowAndTake|TestSplitTxBatch'
                       '|TestPrefetchGenerationGuard|TestSyncParallelFromEnv|TestRingProgressGivesUp|TestRingStallDelay'
                       '|TestRingStallWired|TestDaemonCallTimesOut'
                       # Round 20 merge (RW-01 review)
                       '|TestSplitTxBatchRefusesMissingAndPool',
             # Round 19 merge
             './walletapi/xswd/': 'TestIsLoopbackRemote|TestRemoteConnectionRejected|TestPermissionAliasDeny'
                       '|TestXSWDListenAddrs|TestXSWDServerIsLoopbackOnly'
                       # Round 20 (rpcwallet)
                       '|TestXSWDServerHasHeaderTimeout',
             # Round 20 (rpcwallet)
             './metrics/': 'TestKCPMetricsTypedAndAtomic'
                       # Round 20 merge (storageops)
                       '|TestDiskPathDefaultsToCwdAndFollowsSet|TestWatchFileReportsSizeAndIsBounded|TestProcessMetricsDarwin'
                       '|TestScrapeUsesDiskPathAndFileSizes',
             # Round 20 merge (security)
             './glue/httpguard/': 'TestHostAllowed|TestForeignOrigin|TestGuard|FuzzHostOrigin|TestForeignOriginExcept'}
# Round 21 merge: every test the combined patch adds (the real-Metal and experiment tests that skip unless
# GSPLIT_REAL / GSPLIT_OVERHEAD / GSPLIT_YIELD_EXP is set are left out)
for _pkg, _pat in {
        './cmd/dero-miner/': 'TestCgoYielderCadence|TestMiningLoopsYield|TestCgoYielderHandsOverP|TestFdLimitLeavesRoom'
                             '|TestRaiseFdLimitNeverLowers|TestSplitStaleDropsNormalAfterFinalFlip|TestParseSplitSort'
                             '|TestParseSplitSortProbe|TestSplitCountsGPUSortedHashes|TestGPUStampCheck|TestParseGPUStamps'
                             '|TestRepoGPUStampsMatch|TestIsExecutableImage|TestTrackedBinariesDeclared'
                             '|TestDecodeJobBlobNeverPanics|TestJobVerdict|TestTakeJobDropsMalformed|TestDialGetworkReadLimit'
                             '|FuzzJobVerdict|TestMetricsSplitStaleDropsByReason|TestRunLedgerPaths|TestRunLedgerCleanRun'
                             '|TestRunLedgerRecoversUncleanRun|TestRunLedgerDamagedCheckpoint|TestParseRunLedgerSkipsTornLine'
                             '|TestRunLedgerRotates|TestWriteFileAtomic|TestRunRecordFrom|TestSignalExitWritesRunLedger'
                             '|TestMinerMetricsHandlerProcessSeries|TestRunLedgerSkipsLiveOwnersCheckpoint',
        './cmd/dero-miner/dsac/': 'TestZeroRuns',
        './cmd/dero-miner/gsplit/': 'TestBusyUnionExact|TestBusyUnionMatchesBruteForce|TestBusyUnionBounded|TestReplyLoopDebtOnUnion'
                                    '|TestSelfTestGPUSort|TestSelfTestGPUSortFaultsTurnSortOff|TestMiningGPUSortBitExact'
                                    '|TestGPUSortFailureFallsBackToCPU|TestGPUSortRuntimeMismatchDisablesSort|TestDivertKeepsCPUFed'
                                    '|TestGPUSortConfigGuards|TestGPUSortStaleDropped|TestSortProbeKeepRule'
                                    '|TestSortProbePausesNetLossKeepsGain|TestSortProbeStopsWhenSortOff|TestGPUSortedHashesCounted'
                                    '|TestShmNameUnpredictable|TestNewShmIsPrivateAndUnlinked',
        './cmd/dero-wallet-cli/': 'TestVerifiedMessagePathNeverInput',
        './cmd/derod/': 'TestPrunePreflight',
        './cmd/derod/rpc/': 'TestForeignNodeBucketOnlyForLoopbackForeign|TestWatchTxForeignSubCap|TestWatchTxUnknownExpires'
                            '|TestTxStatusesDedupesRepeats|TestForeignRangeSlotsLeaveRoomForLocal|FuzzTxStatuses',
        './glue/httpguard/': 'TestParseOriginsNeverListsNull|TestGuardRawRequests',
        './metrics/': 'TestProcessCurrentRSSDarwin|TestParseTaskinfo|TestWriteProcessMetricsForMiner',
        './p2p/': 'TestP2PCountersRegisteredEagerly|TestFrameBudgetBoundsLargeFramesInFlight'
                  '|TestFrameBudgetOutboundPoolNotStarvedByInbound|TestGreyPurgeQuarantinesAgainstRegossip'
                  '|TestGreyQuarantineSparesWhitelisted|TestGreyQuarantineExpiresAndEscalates'
                  '|TestGreyQuarantineClearedOnSuccess|TestGreyQuarantineBoundedFailOpen'
                  '|TestGreyQuarantineDialRateModel|TestHandshakeFailureKind'
                  '|TestGreyQuarantineNoBypassViaKnownEntry|TestLazyP2PCountersVisibleAtZero|TestLaggingPeerCount'
                  '|TestTxAnnounceSkipsPeersThatAnnounced|TestTxsToFetchRecordsAnnouncements'
                  '|TestTxKnownBoundedFailOpen|TestTxKnownFloodSavesAnnouncements|TestTxKnownSingleUpgradedNode'
                  '|TestTxWantTakesEachAskedTxOnce|TestUnrequestedTxsDroppedAndScored|TestTxLoopStopsAfterExit'
                  '|TestNotifyINVPassesTxWant',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
# Round 22 merge: every test the combined patch adds. Left out: env-gated tests (GSPLIT_REAL, GSPLIT_CPUMAX,
# GSPLIT_HARNESS, RPCLOAD, DERO_NAT_PROBE_LIVE), the shm fd child helper, and walletapi's
# Test_R22_MultiPayload_Distinct_Blinders, which is built only without -race (//go:build !race: the walletapi
# simulator harness races at 5385d1d already; run it with a plain go test). Fuzz targets run their seed corpora.
for _pkg, _pat in {
        './cmd/dero-miner/': 'TestDutyTunerClimbsToHundredNeverAbove|TestDutyTunerFindsPeak|TestDutyTunerFlatStays'
                             '|TestDutyTunerFloor|TestDutyTunerABBACancelsDrift|TestDutyTunerVoidRestores'
                             '|TestParseDutyFlag|TestCPUThrottleUsesLiveDuty|TestSplitStaleQuietDoesNotCount'
                             '|TestSplitFieldsPerKernelSpans|TestSubmitBucketCapsFlood|TestSubmitLimiterConfig'
                             '|TestSubmitShareChecksBucketFirst|TestJobErrorLogGated|TestTakeJobUsesErrorGate'
                             '|TestParseGPUStampsRequiresHex|TestMetricsR22Splitpipe|TestMetricsSplitPerKernelSpans'
                             '|TestPowTargetMatchesCheckPowHashBig|TestPowTargetNegative|TestSplitNextPrecomputesTarget'
                             '|FuzzMinerParsers',
        './cmd/dero-miner/dsac/': 'TestProfTimerArm64',
        './cmd/dero-miner/gsplit/': 'TestReplyLoopPerKernelSpans|TestSimGPUQueue|TestDutyChargeCost|TestDutyCreditsWallTime'
                                    '|TestDutyBurstBounded|TestDutyBucketHoldsCap|TestFeederPaysDuty|TestSplitServerLUTOps'
                                    '|TestSplitServerWordMask|TestSplitServerPRGALoadAhead|TestNewShmFdCloseOnExec'
                                    '|TestStaleBatchSkipsGPUSHA|TestSetGPUMaxRuntime|TestThrottleAndCollectCounted'
                                    '|TestFinishStaleRecheckIsQuiet',
        './cmd/derod/': 'TestPrunePreflightDanglingSymlink',
        './cmd/derod/rpc/': 'TestCanonicalAccountKey|TestR22RPCWired|TestR22TxResultCacheOnSimulatorChain'
                            '|TestR22SameHashSet|TestR22TxCacheOffByDefault|TestR22TxCacheBounded|FuzzWatchTxParams',
        './cryptography/bn256/': 'TestR22IdentityHasNoCanonicalEncoding|TestR22NonCanonicalXDecodesToIdentity'
                                 '|TestR22FlagByteMalleability|TestR22CanonicalRoundTrip|FuzzDecodeCompressed',
        './cryptography/crypto/': 'TestR22HashUnmarshalTextAcceptsTrailingGarbage|FuzzStatementProofDecode',
        './glue/txcanon/': 'TestCanonicalTxFastPath|TestFlagAliasAcceptedNonCanonical|TestNonCanonicalXRejected'
                           '|TestUnserializableRefused|TestTruncatedTailDecodesThenSerializePanics',
        './p2p/': 'TestRelayAdmitRefusesUnserializable|TestRelayAdmitWired|TestTxKnownFullSetSweepsOnce'
                  '|TestInvBudget|TestClipInvTxs|TestShortTxReplyCountsAsFailure|TestTxWantCountsDelivered'
                  '|TestNotifyINVWiresR22Guards|TestP2PTLSCipherCurveFloor'
                  '|TestStuckSelectEvictsOnlyAfterWindow|TestStuckSelectSparesCatchingUpPeer'
                  '|TestStuckSelectNeverEvictsIncomingOrExempt|TestStuckSelectNeedsCorroboration'
                  '|TestStuckTrackForgetsGoneConnections|TestStuckHoldDoublesAndCaps'
                  '|TestStuckHoldFailsOpenWhenFull|TestStuckSweepEvictsHoldsAndDefers'
                  '|TestDialRefusesStuckHeldAddress',
        './p2p/nat/': 'TestExternalClass|TestProbeVerdict|TestProbeFakeGatewayReadOnly|TestProbeNATPMPOnlyGateway'
                      '|TestProbeUPnPReadOnly|TestManagerProbeModeNeverMaps|TestProbeErrorIsKind',
        './proof/': 'TestR22PaymentProofAmountNotBound',
        './rpc/': 'FuzzAddressDecode',
        './walletapi/': 'TestEncryptWithKeyLeavesPlaintext|TestPickRingOrderRing2NoReuse'
                        '|TestPickRingOrderParityAndIndependence|TestRingOrderKeyLayout'
                        '|TestCheckSignatureRejectsMalleableScalar|TestCheckSignatureRejectsIdentitySigner'
                        '|TestCheckSignatureRejectsAliasedAddress|TestR22RingOrderSpace',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

NORACE_NEW_TESTS = {'./cmd/derod/rpc/': ['TestR23GetworkFanoutOrderedOverSockets'],  # skip under -race (nbio)
                    './walletapi/': ['Test_R23_HF3_Exemption_Is_Height_Bound',  # !race file (simulator races upstream)
                                     'Test_R23b_Same_TXID_Second_Body_Never_Executes',
                                     'Test_R23b_Archive_Audit_Simulator_Chain',
                                     'Test_R23b_Admission_Window_Is_Consensus_Subset']}  # r23b merge (security, port 26232)
# R23 soundness review: the 75 HF3 txids are historical and the TXID commits to height but not the proof
NEW_TESTS['./blockchain/'] = NEW_TESTS.get('./blockchain/', '') + ('|' if './blockchain/' in NEW_TESTS else '') + \
    'TestR23HF3TableIsHistorical|TestR23TxidCommitsToHeightNotProof'
# Round 23 merge: every test the combined patch adds. Left out: the opt-in benches TestQoSContentionAB,
# TestDutyContentionAB (DERO_QOS_BENCH / DERO_DUTY_BENCH) and TestR23GetworkFanoutBench (GETWORK_FANOUT).
# TestR23GetworkFanoutOrderedOverSockets skips itself under -race (vendor nbio poller race); run it without -race.
for _pkg, _pat in {
        './cmd/dero-miner/': 'TestContentionFields|TestCPUThrottleSleepCounted|TestDutyTunerNoiseRejectsRandomSteps'
                             '|TestAbbaNoise|TestMetricsR23DutyTuner|TestJobIDMs|TestTakeJobRecordsTemplateAge'
                             '|TestWaitFirstJob|TestMineblockWaitsForJobNotFixedSleep',
        './cmd/derod/rpc/': 'TestEmissionAuditStepBackfillAndFollow|TestEmissionAuditReorgReaudits'
                            '|TestEmissionAuditSkipsAheadWhenFarBehind|TestEmissionAuditAlertAndError'
                            '|TestEmissionAuditNotableFlow|TestEmissionAuditEnabledSwitch'
                            '|TestEmissionAuditUnexplainedAndErrorDoNotStick|TestEmissionAuditErrorRetryCapped'
                            '|TestR23DeliverJobOrdering|TestR23DeliverJobConcurrentNewestLast|TestR23NextJobSeq'
                            '|TestR23GetworkFanoutOrderedOverSockets|TestGetworkTLSFloor|TestGetworkServerUsesTLSFloor'
                            '|TestDispatchPolicySimulation|TestDispatchDecideOneSendPerChange|TestDispatchDecideRefresh'
                            '|TestDispatchDecideKeepalive|TestDispatchWaitMs|TestJobKeepaliveEnv'
                            '|TestRunJobDispatcherKickLatency|TestRunJobDispatcherRefreshOnTime'
                            '|TestRunJobDispatcherInactive|TestGetworkSessionCount|TestJobTargetFor'
                            '|TestJobDispatchWiring|TestDispatchDecideRetry|TestRunJobDispatcherRetriesStaleJob'
                            '|TestTemplateIsCurrent|TestStaleCountedBroadcastOnly|TestR23FinalHeightScan'
                            '|TestR23FinalityApply|TestR23TxFinalityOnSimulatorChain|TestR23FeeSummary'
                            '|TestR23GetworkBannedKeyOtherSessions|TestR23GetworkBanWired'
                            '|TestSendRawTransactionPrecheckWired|TestEmissionAuditWired|TestR23AbuseKeyIPv6Slash64'
                            '|TestR23RateBucketWeighted|TestR23UnknownMethodsBanEscalates'
                            '|TestR23HonestErrorRatesNeverBan|TestR23ObserveCodes|TestR23RefusalsHammeringEndsInBan'
                            '|TestR23TableBounded|TestR23ConfigureAbuse|TestR23RemoteHTTPProbeBanLoopbackExempt'
                            '|TestR23RemoteHTTPParamFuzzScoredFromReply|TestR23RemoteHTTPRateLimited'
                            '|TestR23WSAssignerAndBannedUpgrade|TestR23GetworkPerIPCap|TestR23GetworkBadShareBan'
                            '|TestR23LocalShareNotStarvedByRemoteFlood|TestR23RefusalCodeSurvivesParams'
                            '|FuzzR23RequestMethods|TestR23FullTableAdmitBounded|TestR23OverflowKeyNeverBanned',
        './dvm/': 'TestR23ExternalTransferToUnregisteredBurns',
        './glue/emission/': 'TestFormulaMatchesConsensus|TestSplitReward|TestEmissionAuditHonestCoinbase'
                            '|TestEmissionAuditHonestTransfersAndRegistration|TestEmissionAuditPlaintextFlowProxy'
                            '|TestEmissionAuditTestnetRegistrationBonus|TestEmissionAuditDetectsExtraCoinbase'
                            '|TestEmissionAuditDetectsMissingCoinbase|TestEmissionAuditDetectsRightTamper'
                            '|TestEmissionAuditDetectsUnregisteredAccount|TestEmissionAuditDetectsDeletedAccount'
                            '|TestEmissionAuditSCPayout|TestEmissionAuditSCRevertAndBurn'
                            '|TestEmissionAuditDetectsSCCreation|TestEmissionAuditDetectsSCChangeWithoutCall'
                            '|TestEmissionAuditSCOverpayIsUnexplained|TestEmissionAuditSkipsProtocolHeights'
                            '|TestMatchPayoutSubsets|TestEmissionAuditPreHF3ReRegistrationIsNote',
        './glue/txcanon/': 'TestR23EveryMempoolEntryRunsTxcanon|FuzzCheck|TestR23SingleByteSweep'
                           '|TestR23ObserveCountsBlockTxOnly',
        './glue/txprecheck/': 'TestPrecheckPassesWellFormed|TestPrecheckRefusesWhatConsensusRefuses'
                              '|TestPrecheckAdmitGatesTheAdd',
        './p2p/': 'TestR23BlockTxObservedNeverRefused|TestR23BlockTxObserveWired'
                  '|TestR23CertSerialCarriesNoPeerIDOrTime|TestRelayAdmitPrechecksStructure'
                  '|TestRelayPrecheckRefusalIsScored|TestStuckSelectFastReevictsKnownHeight'
                  '|TestStuckSweepRecordsHeightForFastCycle',
        './walletapi/mnemonics/': 'FuzzWordsToKey',
        './walletapi/': 'TestR23IntegratedPortKeptWithPayload|TestR23IntegratedPortConflictRefused'
                        '|TestR23IntegratedEmptyPayloadUnchanged|TestR23IntegratedPortOverflowRefused'
                        '|TestR23ReceiverProofAcceptsHonest|TestR23ReceiverProofRefusesRestated'
                        '|TestR23ReceiverProofBindsToStatementD|TestR23ReceiverProofFixture'
                        '|TestR23ReceiverProofWithBurn|FuzzReceivedProofParse'
                        '|TestR23ConnectFailedHandshakeDoesNotLeak|TestR23CallWithoutConnectionIsAnError'
                        '|TestR23ReconnectRacesWithCalls|TestR23DropDoesNotHangOnSilentDaemon'
                        '|TestR23DropClearsConnected|TestR23ZeroSeedRefused',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
# Round 23b soundness
for _pkg, _pat in {
        './cmd/derod/rpc/': 'TestEmissionSeriesCheckpointsPersist|TestEmissionSeriesNotableAndBurns'
                            '|TestEmissionSeriesSwitch|TestEmissionIssuedFollowsReorg',
        './glue/emission/': 'TestEmissionAuditCountsPayloadBurns|TestCumulativeContiguityAndConsistency'
                            '|TestArchiveRangePrunedIsUnavailable|TestTopoMapSkipsUnwrittenSlots'
                            '|TestSeriesTornTailAndChecksum|TestHF3ForensicOnRealBody|TestHF3ClassesMatchTable',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 23b merge: every other test the combined patch adds (forensics, payouts, hashrate, syncp2p, rpcws, crypto,
# security; the soundness ones are above). TestPlutilLint needs /usr/bin/plutil (darwin) and skips elsewhere.
for _pkg, _pat in {
        './cmd/dero-miner/': 'TestR23bThrottleSleepQuietIsR22|TestR23bThrottleSleepContended|TestR23bCPUShareSample'
                             '|TestR23bCPUShareSamplerDriven|TestR23bCPUThrottleUsesShare|TestR23bStartCPUShareSampler'
                             '|TestR23bMetricsCPUShare|TestParsePhaseDuty|TestBalancedFinalDutyKeepsMean|TestJobIsFinal'
                             '|TestPhaseClockBooksTimeAndHashes|TestRegularFractionPrior|TestPhaseCaps'
                             '|TestBalancedPhaseMeansHoldCaps|TestPhaseNoteMovesCaps|TestPhaseWakeSleepWakesOnlyOnLaterChange'
                             '|TestPhaseNoteStampsWakeOnlyFinalToRegular|TestUsageParsesNewFlags'
                             '|TestConsoleExitIgnoredWhenSupervised|TestConsoleLoopWiresExit|TestTakeJobBooksPhase'
                             '|TestCpuThrottleWakesOnPhaseChange|TestCpuThrottleIgnoresJobStream|TestThrottleAchievesPhaseDuty',
        './cmd/derod/rpc/': 'TestMinerAbsentSeconds|TestAbsenceClockFollowsRegisterUnregister|TestMinerAbsentWarnAfter'
                            '|TestAbsenceWarnDue|TestRunAbsenceWatch|TestR23bGetworkCertSerialIsRandom'
                            '|TestR23bEmissionReorgReplacesFlows|TestR23bEmissionErroredRetryCountsFlowsOnce'
                            '|TestR23bOpenSeriesCountsWholeFile|TestR23bReorgTracker|TestR23bReorgLocalRewindIsNotViolation'
                            '|TestR23bReorgPush|TestR23bHF3Facts|TestR23bReorgObserverOnSimulatorChain|TestR23bFinalTxCache'
                            '|TestR23bFinalTxCacheOnSimulatorChain|TestR23bRemoteHTTPNoServerInfo'
                            '|TestR23bRemoteHTTPNoServerInfoGuardOff|TestR23bWSRemoteNoServerInfo|TestR23bGlobalAnomalySurge'
                            '|TestR23bGlobalSurgeCountsBadRequests|TestR23bSendRawTransactionHeaderPeek'
                            '|TestR23bWSHandlerUsesSocketOptions',
        './glue/txcanon/': 'TestR23bRegistrationCanonical',
        './glue/txprecheck/': 'TestR23bPrecheckAdmitCountsEveryAdmission|TestR23bPeekHeightMatchesDeserialize'
                              '|TestR23bPeekHeaderRefusalIsDeserializeRefusal|TestR23bWindowBounds'
                              '|TestR23bHF3TableRefusedByTXID|FuzzR23bPeekHeight',
        './p2p/': 'TestR23bHF3ParityFormula|TestR23bHF3AddPreparesBeforeExecute|TestR23bHF3AddIsAtomic'
                  '|TestR23bAddCompleteBlockCensus|TestSyncHeightGateMatchesPerBlockRuleWithFewerReads'
                  '|TestSyncHeightGateReloadsBeforeSkipping|TestSyncPathUsesHeightGate'
                  '|TestR23bRelayWindowDropsBeforeMempool|TestR23bRelayHF3TableRefused'
                  '|TestR23bRelayWindowPassesInWindow',
        './tools/launchd/': 'TestProgramArgsAlwaysSupervisedOnce|TestCheckRefusesPlaceholderWallet|TestRunTemplateAndStrict'
                            '|TestRenderEscapes|TestPlutilLint|TestR30ProcessTypeInteractive'
                            '|TestR30bLeverDefaults',   # r30 post-close (B291): the R30 levers are the generator's defaults
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 24 merge (AI24-6, self-detected by harness/intel/area_intel.py): every TestR24* the combined patch adds, so the
# S3 test stage runs them per package (harness/kat/test_new_tests_registered_r24.py fails on an unregistered one).
# Left out (run 3 S3 FAIL: they SKIP without their env, and S3 needs every registered name to PASS): the opt-in
# simulator harnesses TestR24EvictionSparesTemplateTxs (R24_EVICT=1) and TestR24TxpoolLoad (R24_TXPOOL_LOAD=1); the KAT
# recognises an env-gated t.Skip and requires such a test to stay out.
for _pkg, _pat in {
        './cmd/derod/rpc/': 'TestR24AggregateShortfallNotScored|TestR24ContentTypeRefusalScoredRemoteOnly'
                            '|TestR24ContentTypeShape|TestR24DecoyBCacheTTLAndBound|TestR24DecoyBFromPilot'
                            '|TestR24DecoyCacheConcurrent|TestR24DecoyCoin|TestR24DecoySamplerBudgetBound'
                            '|TestR24DecoySamplerIsDepthCorrected|TestR24DropMinedKeepsOrder|TestR24FeeEstimateCoversPoolGate'
                            '|TestR24FeeEstimateSkipsMined|TestR24FlipL9Sample|TestR24FlipSlowThreshold'
                            '|TestR24ForeignSocketPaysItems|TestR24GetRandomAddressUsesSampler'
                            '|TestR24GetTxStatusWiresPoolDetail|TestR24HandlersReleaseItems|TestR24HonestPollingKeepsTrust'
                            '|TestR24ItemWeightedAdmission|TestR24MonetaryIntegrityCarriesEveryEmissionTotal'
                            '|TestR24MonetaryIntegrityLiveShape|TestR24NoteFlipBooksL9|TestR24NoteFlipCountsSlow'
                            '|TestR24NoteTemplateBoundAndDedupe|TestR24PoolStatusExpiryHeights|TestR24PoolStatusTemplateOrder'
                            '|TestR24PrewarmedFleetBannedLikeFresh|TestR24ProbesDoNotEarnTrust|TestR24RecentMinedScanWindow'
                            '|TestR24RemoteBodyItemsTotal|TestR24RemoteHTTPBatchOfFullCallsRefused'
                            '|TestR24RemoteHTTPItemsCharged|TestR24SendJobPassesTrigger'
                            '|TestR24SendRawTransactionRefusesKnownInvalidBeforeDecode|TestR24SimLiveFlipDefinitions'
                            '|TestR24SocketItemsChargedAndBounded|TestR24StrikeEndsTrust|TestR24TemplatesNotedWhereHandedOut'
                            '|TestR24TrustRevokedByProbing|TestR24TrustedProbeInBannedAggregateRefused'
                            '|TestR24TrustedProbesScoreAggregate|TestR24VerifyAggShortRetryFloodEndsBanned'
                            '|TestR24VerifyIgnoredFieldCannotHideItems|TestR24VerifyL9DeadSeenFromTrigger'
                            '|TestR24VerifyL9NoOrFutureTrigger|TestR24VerifyNeighbourCannotRevokeHonestTrust'
                            '|TestR24VerifyNonObjectElementKeepsAdmission',
        './glue/txcanon/': 'TestR24AdmitRunsTxpolicy',
        './glue/txpolicy/': 'TestR24ConcurrentIdenticalBytesVerifiedOnce|TestR24DerodAttachesPolicy'
                            '|TestR24DerodSetsMinedSource|TestR24DerodSetsProtectedSource|TestR24DetachedIsPassThrough'
                            '|TestR24FeeToEnterMatchesGate|TestR24KnownInvalidBoundAndTTL'
                            '|TestR24KnownInvalidBytesNotReverified|TestR24KnownInvalidPreDecode'
                            '|TestR24LeaderPanicReleasesFollowers|TestR24LessRateExactAndNoOverflow'
                            '|TestR24MinedTxsDoNotOccupyCap|TestR24NegCacheCannotPoisonValidBytes'
                            '|TestR24OnlyProofFailuresRemembered|TestR24PanickingAdmissionLeavesPolicyUsable'
                            '|TestR24PoolBelowCapAdmitsAnyFee|TestR24PoolFullEvictsLowestPayingForBetterTx'
                            '|TestR24PoolFullNotRemembered|TestR24PoolFullRefusesLowFeeBeforeVerification'
                            '|TestR24ProtectedTxsNeverEvicted|TestR24RegistrationBypassesPolicy'
                            '|TestR24SummaryCachedBetweenAdmissions',
        './p2p/': 'TestR24ChainLocatorSkipsUnreadableRecord|TestR24CompactBlockTxsRawMatchPool'
                  '|TestR24CompactPathObservesAfterAccept|TestR24FetchPeekHidesBadResponse'
                  '|TestR24FetchPeekNeverWaitsNorReorders|TestR24HandshakeAcceptedProvesAddress'
                  '|TestR24NextOverlapUsesPeekOnlyForLastBlock|TestR24OverlapCovered|TestR24OverlapPrewarmedFlag'
                  '|TestR24OverlapRecordsRan|TestR24PenaltyEvictPrefersUnbanned|TestR24PenaltyHardBoundAllBanned'
                  '|TestR24PrewarmDiffEnvOff|TestR24PrewarmDiffForgedInputs|TestR24PrewarmDiffOncePerBlock'
                  '|TestR24PrewarmIntoOwnCounter|TestR24PrewarmSecondsGoToTheirCounter|TestR24ProvenLaneBounded'
                  '|TestR24ProvenLaneSurvivesNetgroupDrain|TestR24ProvenLaneSurvivesSpoofDrain'
                  '|TestR24ProvenSetBounded|TestR24SyncLoopSkipsCoveredBlock|TestR24SyncLoopWiring'
                  '|TestR24TryCompactPassesRaws|TestR24VerifyLocatorIdenticalToUpstream'
                  '|TestR24VerifyPanickedOverlapNotCovered|TestR24VerifyPeekWithShapeChanges',
        './tools/getworkprobe/': 'TestR24ProbeParse|TestR24ProbeSummary|TestR24VerifyProbeFlipIsNotAnUpperBound',
        './tools/launchd-derod/': 'TestR24DerodArgsAndPaths|TestR24DerodCheckRefuses|TestR24DerodPlutilLint'
                                  '|TestR24DerodRenderEscapes|TestR24DerodRunTemplateAndStrict|TestR24KnownFlagsMatchDerodUsage',
        './tools/nodehealth/': 'TestR24HealthContentTypeAndEmpty|TestR24HealthDownAndErrors|TestR24HealthFallbackTipAge'
                               '|TestR24HealthSynced|TestR24HealthUnhealthy',
        './walletapi/': 'TestR24ProofArgumentsMatchesNewAddress|TestR24V2ReceiverProofCrossScidAndRestart'
                        '|TestR24V2ReceiverProofGuardVsReaders|TestR24V2ReceiverProofPreexistingAndStale'
                        '|TestR24V2ReceiverProofRepeatIsWithheld|TestR24V2ReceiverProofSameTxidIsNotARepeat',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
# r25 (rpcrobust): typed RPC errors (B85 pruned state, B86 input panics, B80 header-by-hash), additive txs_status and
# total_supply_basis (BD6), the chain-swap lock (B41), the wallet /json_rpc request shape (B40)
for _pkg, _pat in {
        './cmd/derod/rpc/': 'TestR25BlockHeaderByHashUnknownIsError|TestR25EncryptedBalanceBadAddressTypedError'
                            '|TestR25EncryptedBalancePrunedOverJSONRPC|TestR25EncryptedBalancePrunedTopoTypedError'
                            '|TestR25GetInfoTotalSupplyBasis|TestR25GetSCPrunedTopoTypedError'
                            '|TestR25GetTransactionStatusOverJSONRPC|TestR25NameValueNotAKeyIsTyped'
                            '|TestR25PrunedRecordShapeRefused|TestR25ResolverChainSwapRaceFree|TestR25ScidColonRefused'
                            '|TestR25StateRecordZeroBlockRefused|TestR25StateRefusalLogRateLimited|TestR25TxLookupStatesForged'
                            '|TestR25NoUnlockedGlobalChainSwap',  # r25 verify-rpcrobust (B41 completion)
        './walletapi/rpcserver/': 'TestR25WalletContentTypeVariantsServed|TestR25WalletJSONRPCWired'
                                  '|TestR25WalletRefusalsCarryJSONRPCBody',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 25, consensus dimension (CO24-C1..C7, dero-rft §7 B55-B61): the TestR25* of p2p/r25_consensus_obs_test.go and
# cmd/derod/rpc/r25_consensus_test.go (none is env-gated).
for _pkg, _pat in {
        './p2p/': 'TestR25MiniblockRefusalCountedAndRateLimited|TestR25BlockRejectReason|TestR25BlockRejectionAttributed'
                  '|TestR25SeenTableFirstWinsAndBounded|TestR25AltTrackerSettles|TestR25ConsensusObsOnSimulatorChain',
        './cmd/derod/rpc/': 'TestR25HeaderMinersKeepSlots|TestR25BlockFees|TestR25ReorgLifetimePersistsAcrossRestarts'
                            '|TestR25ConsensusStatsParams|TestR25ConsensusRPCOnSimulatorChain',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 25, consensus verifier (p2p/r25_verify_consensus_test.go): alt settle reads outside the tracker lock, settled
# once under concurrency, routine skips (advance/previous block) off the console. None is env-gated.
for _pkg, _pat in {
        './p2p/': 'TestR25AltSettleReadsOutsideLock|TestR25AltSettleConcurrentOnce|TestR25RoutineRejectionsStayOffConsole',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# r25 (cryptodisc): BD9 non-reduced proof-scalar encodings (pinned accept table on honest proofs) and B22 (exactly one
# final miniblock above 399,000); both pin consensus rules as they are, no behaviour change
for _pkg, _pat in {
        './blockchain/': 'TestR25ExactlyOneFinalMiniblock',
        './cryptography/crypto/': 'TestR25HonestProofVerifies|TestR25ScalarReencodeVerifies',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# r25 secpool (security + mempool): B47 unservable-sync hold, B48 proven-lane netgroup quota and fresh-key burst,
# B42 rebroadcast skips mined txs, B44 cap reservation and mined-set summary, BD5 non-reduced proof scalars
for _pkg, _pat in {
    './p2p/': 'TestR25ProvenQuotaOneNetgroupCannotEvictHonest|TestR25ProvenFullSetEvictsLargestNetgroup'
              '|TestR25ProvenQuotaExemptsNonPublic|TestR25ProvenQuotaKeepsNewestOfGroup|TestR25ProvenQuotaAttackBound'
              '|TestR25SyncUnservableAttemptsPerHour|TestR25TriggerSyncSkipsHeldPeer'  # r25 merge: on the peers B47 hold
              '|TestR25RebroadcastSkipsMinedTx|TestR25DerodSetsP2PMinedSource',
    './glue/txpolicy/': 'TestR25CapHoldsUnderConcurrentAdmissions|TestR25ReservationReleasedOnFailure'
                        '|TestR25FeeToEnterCountsReserved|TestR25SummaryFollowsMinedSet'
                        '|TestR25SummaryCachedWhileMinedSetUnchanged',
    './glue/txcanon/': 'TestR25ProofScalarOffsetsMatchSynth|TestR25NonReducedProofScalarRefused'
                       '|TestR25MainnetTxsReducedAndJudged|TestR25ObserveCountsNonReducedBlockTx',
    './cmd/derod/rpc/': 'TestR25FreshKeyBurstQuarter|TestR25FreshKeysAcrossAggregates'
                        '|TestR25FreshBurstHonestClientsUnaffected',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# r25 perfops (B35 launchd-derod -preflight dry run; B39 getworkprobe node-counter deltas)
for _pkg, _pat in {
        './tools/launchd-derod/': 'TestR25PreflightReady|TestR25PreflightRunningDerodSameStore|TestR25PreflightPorts'
                                  '|TestR25PreflightFilesystem|TestR25PreflightRefusalsAndLint|TestR25PreflightRunFlag'
                                  '|TestR25PreflightRealProbes|TestR25VerifyPreflightDerodNames|TestR25VerifyPreflightUnresolvedDataDir',
        './tools/getworkprobe/': 'TestR25ProbeParseProm|TestR25ProbeFlipDelta|TestR25ProbeReadCounters',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 25 (peers dimension, CO24-N1..N7, B47, B70; artifacts/dero-rft.md §8 row 'peers'): every TestR25* it adds
for _pkg, _pat in {
        './p2p/': 'TestR25PenaltyLastReasonsAndScore|TestR25PeerInfoCarriesPenaltyAndCounters'
                  '|TestR25PenaltySeriesRegisteredEagerly|TestR25ScoreBanCarriesSourceAndReason|TestR25BanMetaLifetimeAndLoad'
                  '|TestR25ChainRequestsCounted|TestR25InvClipsPerConnection|TestR25ShortAnswerTypedLoggedCounted'
                  '|TestR25SyncHoldEscalatesAndForgives|TestR25SyncHoldWiring|TestR25StuckHoldsListed|TestR25OffendersListed'
                  '|TestR25NoObservedPeerAddressInSources|TestR25TwoInvalidPowDoNotBan|TestR25OffenceRingOrderAndSaturation'
                  '|TestR25OffenceLogBounded'
                  '|TestR25VerifyBanSidecarSavedAndSourceCounted|TestR25VerifyPeerInfoHoldMatchesSkip',  # r25 verify-peers
        './cmd/derod/rpc/': 'TestR25GetPeerInfoObservatoryLists',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 26 (forensics-data: the (a2) tool tools/forensics/a2, B95/B76; artifacts/dero-rft.md §8 forensics-data)
for _pkg, _pat in {
        './tools/forensics/a2/': 'TestR26A2DatadirGuard|TestR26A2SectionCheck|TestR26A2ChunksFor|TestR26A2CompleteBlockChecks'
                                 '|TestR26A2PlanContiguous|TestR26A2PeerFilePrivacy',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 26 (node-rpc dimension, dero-rft §7 B100, B104 node half, B43 root cause): typed NameToAddress / explorer
# answers, the GetRandomAddress decoy window at every height, and the decode of the two captured B43 failures
for _pkg, _pat in {
        './cmd/derod/rpc/': 'TestR26NameToAddressUnknownIsNotFound|TestR26NameLookupErrorClasses'
                            '|TestR26EncryptedBalanceOmittedTopoheightOnPrunedNode|TestR26DecoyWindowTopo'
                            '|TestR26RandomAddressNeverOffersAFreshlyChangedAccount|TestR26ExplorerUnknownParamsRefused'
                            '|TestR26ExplorerBelowPrunePointTyped|TestR26ExplorerPrunedShapeRecord',
        './cmd/simulator/': 'TestR26B43CapturedFailuresDecoded',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
# run logs live outside every corpus root: the log is appended to while S7 hashes the corpus, so a log under
# harness/runtime/ made G3 (corpus current) fail on the pipeline's own writes (2026-10-21)
EVENTS = HARNESS / f'loop/runs/pipeline_{TS}.jsonl'
SUMMARY = {'run': TS, 'stages': {}, 'ok': False, 'mode': 'full'}


def now():
    return datetime.datetime.now().astimezone().isoformat(timespec='seconds')


LAST_START = ['run']                  # r29: the stage that last STARTed (a HUNG outside S7 is booked to it)


EVENT_LOCK = threading.Lock()         # R35 B370: S3k's KAT pool calls sh() (and its 'hang' event) from worker threads


def event(stage, status, **kv):
    if status == 'START':
        LAST_START[0] = stage
    rec = {'t': now(), 'stage': stage, 'status': status, **kv}
    with EVENT_LOCK:                  # one whole line per event: worker threads never interleave a record line
        with EVENTS.open('a') as f:
            f.write(json.dumps(rec) + '\n')
        print(f"[{rec['t']}] {stage:8s} {status:5s} " + ' '.join(f'{k}={str(v)[:160]}' for k, v in kv.items()), flush=True)
        if status in ('PASS', 'FAIL', 'SKIP', 'REFUSED', 'PAUSED'):     # r24: PAUSED (miner track, §0.3)
            SUMMARY['stages'][stage] = {'status': status, **{k: v for k, v in kv.items()}}


def _hangkit():
    """r29 (rft §5 long-job liveness): kit/hangkit.py, loaded ONCE (sh() and S7 must share one Hung class, or S7's
    isinstance check misses sh()'s Hung — found by KAT PH2), or None in a copy without kit/ (sh() is then plain
    subprocess.run)"""
    if hasattr(_hangkit, 'mod'):
        return _hangkit.mod
    try:
        spec = importlib.util.spec_from_file_location(f'hangkit_for_pipeline_{id(HARNESS)}', HARNESS / 'kit/hangkit.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
    except (OSError, ImportError, SyntaxError):
        m = None
    _hangkit.mod = m
    return m


def go_test_timeout(cmd, timeout):
    """r34: `go test` has its OWN default -timeout of 10 m, below most of the pipeline's limits: S3a's 148 new dvm
    tests x 3 under -race passed every test and still panicked 'test timed out after 10m0s' at 600 s of 1800
    (pipeline_20261119T015745, broken ['<package>']). A go test command without -timeout gets the pipeline's limit
    less 60 s, so the harness limit (with its hang diagnosis) stays the outer bound. Pure."""
    if not isinstance(cmd, list) or cmd[:2] != ['go', 'test'] or any(str(x).startswith(('-timeout', '--timeout')) for x in cmd):
        return cmd
    return cmd[:2] + [f'-timeout={max(60, int(timeout) - 60)}s'] + cmd[2:]


RUN_DIRTY_SCOPE = 'tracked+untracked'      # restart_cert.DIRTY_SCOPE: F5 trusts only a dirty flag of this scope


def run_head(root=ROOT):
    """R34 GT-B106 (D-GT-75): {'head': the HEAD commit, 'dirty': tracked files changed OR untracked files present}
    for the run BEGIN event, so harness/kit/restart_cert.py can name the full run that certifies a binary's source
    commit (a dirty tree certifies no commit). R35 B379 (HK-01): untracked, non-ignored files count (an untracked .go
    file is built and tested but is in no commit); ignored files (runtime records, bin/) do not; dirty_scope says so.
    {'head': None, ...} when git cannot answer."""
    def g(*a):
        r = subprocess.run(['git', *a], cwd=root, capture_output=True, text=True, timeout=60)
        return r.stdout.strip() if r.returncode == 0 else None
    head = g('rev-parse', 'HEAD')
    st = g('status', '--porcelain', '--untracked-files=normal')
    return {'head': head, 'dirty': None if st is None else bool(st), 'dirty_scope': RUN_DIRTY_SCOPE}


def sh(cmd, timeout=1800, cwd=ROOT, env=None):
    """r29: every command runs in its own process group under kit/hangkit.run_bounded: past `timeout` the WHOLE group
    is stopped (go test's test binaries included) and hangkit.Hung (a subprocess.TimeoutExpired) carries the leaf
    frames and the last output lines; a 'hang' event records them before it propagates. r34: go_test_timeout."""
    cmd = go_test_timeout(cmd, timeout)
    HK = _hangkit()
    env = {**os.environ, **(env or {})}
    if HK is None:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, shell=isinstance(cmd, str), env=env)
        return r.returncode, r.stdout, r.stderr
    try:
        return HK.run_bounded(cmd, timeout, cwd=cwd, env=env, shell=isinstance(cmd, str))
    except HK.Hung as e:
        event('hang', 'INFO', cmd=' '.join(map(str, cmd)) if not isinstance(cmd, str) else cmd, timeout=timeout,
              diagnosis=e.diagnosis, tail=e.tail)
        raise


CONTENTION_FACTOR_MAX = 3.0            # r30 post-close: the liveness limit stretches at most x3 under CPU contention


def contention_factor(c):
    """r30 post-close (B252f): how much slower a step runs on the cores the census leaves free.
    factor = clamp(ncpu / max(1, ncpu - miner - foreign - node cores), 1, CONTENTION_FACTOR_MAX). Pure.
    An unknown or failed census is 1.0: the limit is never stretched on a guess. Only the liveness hard limit
    scales; no gate, KAT threshold or STEP_BUDGETS row changes (pipeline_20261113T003909: a 180 s row HUNG at
    544 s of 540 with the miner on 18 of 20 cores; standalone it passed in 633 s)."""
    try:
        n = float(c.get('ncpu') or 0)
        busy = sum(float(c.get(k) or 0) for k in ('miner_cores', 'foreign_cores', 'node_cores'))
    except (AttributeError, TypeError, ValueError):
        return 1.0
    if n <= 0:
        return 1.0
    return round(min(CONTENTION_FACTOR_MAX, max(1.0, n / max(1.0, n - busy))), 2)


def step_timeout(step, budgets, hk, factor=1.0):
    """r29: the hard limit of one S7 step = hangkit.budget_timeout(its STEP_BUDGETS row, else the default row);
    2400 s (the pre-r29 literal) when the budget document or the kit is missing. Pure.
    r30 post-close: x factor (contention_factor of the census at the stage start; 1.0 on a quiet box)."""
    if hk is None or not isinstance(budgets, dict):
        return 2400
    import re as _re
    key = _re.sub(r'pipeline-\d{8}T\d{6}', 'pipeline-<TS>', str(step).strip())
    b = (budgets.get('steps') or {}).get(key, budgets.get('default_s', 60))
    return round(hk.budget_timeout(b) * max(1.0, float(factor)), 1)


PAGE_CHECKS = (['harness/kit/soundpage.py', '--check-gen'], ['harness/kit/soundpage.py', '--check-known'],
               ['harness/kit/soundpage.py', '--check-measured'], ['artifacts/src/gen_enhancements.py', '--check'])
PAGE_SOURCES = ('artifacts/dero-rft.md', 'artifacts/dero-soundness-{r}.html', 'artifacts/dero-enhancements-r28-r30.html')
# r34 (INF-H1): the round's static registration audit (orphan tool, unregistered KAT, literal figure; ~3-5 s) also runs
# before S1. It ran only as the LAST S7 step: pipeline_20261115T234536, _20261116T121035 and _20261118T090148 failed
# there after 3,612 s, 12,777 s and 4,058 s on a defect the tree already had at BEGIN. The S7 step stays (records the
# run itself writes are added files too).
REGISTRY_CHECKS = (['harness/intel/coherence_audit.py'],)


def page_problems(checks, dirty):
    """r30 post-close (B271a, D-25): why the COMMITTED generated pages cannot pass this run, before it spends ~30 min.
    checks = [(argv, rc)] of PAGE_CHECKS on the work tree; dirty = page sources with uncommitted changes. Pure.
    pipeline_20261113T022829 failed after 27 min at test_ledger_pages_r30 'soundness page generated blocks are stale':
    b1c0131d/ee74da8e changed rft rows that feed the soundness page without regen_round --apply."""
    out = [f"stale: {' '.join(a)} exit {rc} (run harness/pipeline/regen_round.py --apply, then commit)"
           for a, rc in checks if rc != 0]
    out += [f'uncommitted: {d} (the KATs read the committed pages: regen_round --apply, then commit)' for d in dirty]
    return out


def pages_preflight():
    """r30 post-close (B271a): the page-freshness checks + a clean page set, as a stage before S1; FAIL fast (exit 10)"""
    rid = str(CUR_ROUND.get('id') or '')
    checks = [(a, sh([sys.executable, '-I'] + a, timeout=300)[0]) for a in PAGE_CHECKS]
    srcs = [s.format(r=rid) for s in PAGE_SOURCES]
    st = sh(['git', 'status', '--porcelain', '--'] + srcs, timeout=60)
    dirty = sorted(set(porcelain_paths(st[1] or '')))       # R35 w2: the shared kit/gitporcelain parser (renames, quoting)
    probs = page_problems(checks, dirty)
    for a in REGISTRY_CHECKS:                                           # r34 (INF-H1)
        if (ROOT / a[0]).is_file():
            rc_a, out_a, err_a = sh([sys.executable, '-I'] + a, timeout=300)
            if rc_a != 0:
                tail_a = [l for l in (out_a + err_a).splitlines() if l.startswith('FAIL')][:8]
                probs.append(f"registry: {' '.join(a)} exit {rc_a} {tail_a} (register the file: areas.json kat_files, "
                             f"STEP_BUDGETS row, NEW_TESTS or a reaching KAT; then commit)")
    if probs:
        event('pages', 'FAIL', why=probs)
        finish(10)
    event('pages', 'PASS', checks=len(checks), sources=srcs)


# ───────────────────────────── R35 B370 (HT-02, FX-05): the record preflight ─────────────────────────────
# Record-only gates were judged only at the end of S7: pipeline_20261123T115502 failed G36 after 20,328 s, and its
# BEGIN commit (b463b1c4) already held an audit of gt_cycle_mainnet_20261121T201702 (settled False) against the
# game_settled evidence _20261121T010441. Only a verdict S7 CANNOT change fails here (a gate whose record S7
# re-derives is judged at S7, as before: G25 fails at HEAD 84a3e323 on a src-arch page S7 rebuilds, G37 on a step-G
# record S7 rewrites). Checks: (1) G36: S7's gt_pipeline re-audits only the NEWEST gt_cycle_mainnet record
# (gt_pipeline st_playbook), so a non-PASS G36 whose 5/5 evidence is not that record stays INFO, which gate_tally
# fails; (2) project-only with the regen close: a source file already dirty at BEGIN fails s8_regen_close's tree check.
# Exit 10, naming the gate, in seconds.
CYCLE_REC = 'harness/runtime/gt_mainnet_cycle.json'


def g36_preflight(root, gg, info_gates=()):
    """('PASS' | 'WARN' | 'FAIL', detail) of G36 as S7 will judge it, from the committed records only. Pure but for
    reads under root; gg = harness/gametheory/gt_gate.py (injectable)."""
    if 'G36' in info_gates:
        return 'PASS', 'G36 is an INFO gate (an INFO verdict passes)'
    ok, det = gg.g36(root)
    if ok is True:
        return 'PASS', det
    try:
        c = json.loads((Path(root) / CYCLE_REC).read_text())
    except (OSError, ValueError):
        return 'WARN', f'{det} (no readable {CYCLE_REC}: judged at S7)'
    steps = c.get('steps') or {}
    full = all((steps.get(s) or {}).get('status') == 'measured' and (steps.get(s) or {}).get('evidence')
               for s in getattr(gg, 'CYCLE', ()))
    ev = (steps.get('game_settled') or {}).get('evidence')
    recs = sorted((Path(root) / 'harness/runtime').glob('gt_cycle_mainnet_*.json'))
    newest = f'harness/runtime/{recs[-1].name}' if recs else None
    if full and ev and newest != ev:
        return 'FAIL', (f'G36 {det}; S7 re-audits only the newest cycle record ({newest}), not the game_settled evidence '
                        f'({ev}), so G36 stays INFO and fails the run at S7 (fix the record or the audit, then commit)')
    return 'WARN', f'{det} (S7 re-derives the audit of {newest}: judged at S7)'


def records_preflight(project_only=False, regen=True, root=None, gg=None, porcelain=None):
    """R35 B370: the committed-record checks of S7 whose verdict no S7 step can change, before S1; FAIL fast (exit 10).
    gg / porcelain (git status text) injectable (KAT)."""
    t0 = time.monotonic()
    root = Path(root or ROOT)
    probs, warns = [], []
    try:
        if gg is None:
            spec = importlib.util.spec_from_file_location(f'gt_gate_preflight_{id(root)}', root / 'harness/gametheory/gt_gate.py')
            gg = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(gg)
        st, det = g36_preflight(root, gg, getattr(RT, 'INFO_GATES', ()) if RT else ())
    except Exception as e:                                        # noqa: BLE001 — an unreadable check is judged at S7
        st, det = 'WARN', f'G36 preflight could not run: {type(e).__name__}: {e}'
    (probs if st == 'FAIL' else warns if st == 'WARN' else []).append(f'G36: {det}'[:600])
    if project_only and regen:
        if porcelain is None:
            porcelain = sh(['git', 'status', '--porcelain', '--untracked-files=all'], timeout=60)[1] or ''
        bad = tree_dirt(porcelain_paths(porcelain))
        if bad:
            probs.append(f'regen: sources dirty at BEGIN {bad[:20]}: s8_regen_close fails its tree check on them '
                         f'(commit or revert them, or run with --no-regen)')
    secs = round(time.monotonic() - t0, 1)
    if probs:
        event('records', 'FAIL', why=probs, warnings=warns, secs=secs)
        finish(10)
    event('records', 'PASS', checks=['G36'] + (['regen-dirty'] if project_only and regen else []), warnings=warns, secs=secs)


def run_step(st, timeout, sh_fn, hk):
    """r29: (rc, out, err, hung) of one S7 step; a step past its hard limit is hung = {timeout, diagnosis, tail} with
    rc None (reported as HUNG by the caller) instead of a pipeline that waits without end or dies on a traceback."""
    try:
        rc, out, err = sh_fn(st, timeout=timeout)
        return rc, out, err, None
    except Exception as e:                                           # noqa: BLE001 — only a Hung is turned into a verdict
        if hk is None or not isinstance(e, hk.Hung):
            raise
        return None, e.tail or '', '', {'timeout': timeout, 'diagnosis': e.diagnosis, 'tail': e.tail,
                                        'bound': getattr(e, 'why', 'HUNG')}   # r34 (INF-H13): HUNG or RSS


# ───────────────────────────── r34 (INF-H4): the record fence ─────────────────────────────
# A live job that writes a record into the tracked tree while the run goes is lesson 40 from OUTSIDE the pipeline
# (pipeline_20261118T025648: gt_pool_mainnet_<ts>.json landed at 03:50, GP9 failed ~2 h later). The snapshot of the
# LIVE_RECORDS shapes (kit/recordfence.py) taken at BEGIN is compared at every S3k/S7 step boundary: a change no step
# makes fails the run at once with the file name (exit 10), instead of a page KAT later. Live jobs write through the
# outbox (recordfence.write_record); regen_round --apply ingests it with the page re-render.
FENCE = {'mod': None, 'snap': None}


def _recordfence():
    if FENCE['mod'] is None:
        try:
            spec = importlib.util.spec_from_file_location(f'recordfence_for_pipeline_{id(HARNESS)}', HARNESS / 'kit/recordfence.py')
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            FENCE['mod'] = m
        except (OSError, ImportError, SyntaxError):
            FENCE['mod'] = False
    return FENCE['mod'] or None


def fence_begin():
    """the BEGIN snapshot + the outbox records the tree lacks (INFO: a run judges the committed tree; regen ingests)."""
    rf = _recordfence()
    if rf is None:
        return
    FENCE['snap'] = rf.snapshot(ROOT)
    pend = rf.pending(ROOT)
    event('fence', 'INFO', live_records=len(FENCE['snap']), outbox_pending=len(pend),
          pending=[r for r, _ in pend[:10]], note='regen_round --apply ingests them with the page re-render' if pend else '')


def fence_check(stage, step):
    """[rel] of LIVE_RECORDS changed since the last check (the snapshot moves on, so one write is reported once)."""
    rf = _recordfence()
    if rf is None or FENCE['snap'] is None:
        return []
    now_ = rf.snapshot(ROOT)
    ext = rf.external_writes(FENCE['snap'], now_)
    FENCE['snap'] = now_
    if ext:
        event(stage, 'INFO', external_write=ext[:20], after_step=step, fix=rf.FIX)
    return ext


# ───────────────────────────── r34 (INF-H6): --keep-going (project-only) ─────────────────────────────
# Every S7 failure called finish(10) at once: lesson 25 recorded four project-only runs in a row, each finding ONE
# defect; 33.9 h of the 43.8 h of pipeline wall since 2026-11-15 was spent in failed runs. With --keep-going (only
# with --project-only: install still needs a clean full run) S7 runs every step, books each failure, and exits 10 at
# the end naming all of them.
KEEP_GOING = [False]
S7_FAILS = []


def s7_failed(step, **kv):
    """one S7 step failed: fail now (default), or book it and go on (--keep-going)."""
    if KEEP_GOING[0]:
        S7_FAILS.append({'step': step, **{k: (str(v)[:300] if k == 'tail' else v) for k, v in kv.items()}})
        event('project', 'INFO', failed_step=step, kept_going=len(S7_FAILS), **kv)
        return
    event('project', 'FAIL', step=step, **kv)
    finish(10)


LAST_RPC_ERROR = {}


def rpc(url, method, params=None):
    body = json.dumps({'jsonrpc': '2.0', 'id': '1', 'method': method, **({'params': params} if params else {})}).encode()
    req = urllib.request.Request(url, data=body, headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=8) as r:
        d = json.loads(r.read())
    if d.get('result') is None:
        LAST_RPC_ERROR[url] = d.get('error') or d          # keep what the node said instead of a bare None
    return d.get('result')


def finish(code):
    SUMMARY['ok'] = code == 0
    SUMMARY['finished'] = now()
    SUMMARY['events'] = str(EVENTS.relative_to(ROOT))
    tmp = HARNESS / 'loop/.PIPELINE_LAST.json.tmp'          # R22: atomic (the gates and the next run read it)
    tmp.write_text(json.dumps(SUMMARY, indent=1))
    os.replace(tmp, HARNESS / 'loop/PIPELINE_LAST.json')
    # R23b: a --project-only / --soundness-only / --gpu-bench-only run replaced PIPELINE_LAST with a record holding no
    # test, A/B or shadow stage, so G20's A/B check read nothing (it passed vacuously after c7ded01's 062228 run). A run
    # that reached the A/B stages is ALSO kept as PIPELINE_FULL_LAST, which G20 reads when the newest record is partial.
    if full_record(SUMMARY):
        tmp.write_text(json.dumps(SUMMARY, indent=1))
        os.replace(tmp, HARNESS / 'loop/PIPELINE_FULL_LAST.json')
    event('done', 'END', ok=SUMMARY['ok'], summary='harness/loop/PIPELINE_LAST.json')
    sys.exit(code)


def full_record(summary):
    """R23b: a record G20 can judge A/Bs from: a full-mode run that reached S4b (minerbench) with a status. Pure."""
    return summary.get('mode', 'full') == 'full' and 'minerbench' in (summary.get('stages') or {})


# ───────────────────────────── r31 (B252c): the S1/S2 stage-result cache (opt-in: --stage-cache) ─────────────────────────────
# A died pipeline re-ran S1-S7 in full (closed-loop run 9 after run 8). S1 guard and S2 format are pure functions of
# (HEAD, the work tree incl. untracked files, the stage's argv, the Go env subset, the Go toolchain): a PASS of a run
# whose key equals this one is reused and recorded as an event naming the key and the prior record. Every other stage
# reads time, box load or live state and is never cached. KEY_EXCLUDE = the pipeline's own outputs, which neither
# consensus_guard.py nor gofmt/vet read (KAT SC5 checks consensus_guard.py names none of them); ignored *.go files are
# added to the key (consensus_guard greps every *.go file, ignored or not). A FAIL is never cached.
STAGE_CACHE = [False]
STAGE_CACHE_FILE = HARNESS / 'loop/runs/stage_cache.json'
STAGE_CACHE_KEEP = 20                 # entries kept per stage
KEY_ENV = ('GOFLAGS', 'GOOS', 'GOARCH', 'CGO_ENABLED', 'GOEXPERIMENT', 'GOWORK', 'GO111MODULE', 'GOTOOLCHAIN', 'GOPATH',
           'GOROOT', 'GOMODCACHE', 'GOPROXY', 'GONOSUMDB', 'GOPRIVATE')
KEY_EXCLUDE = ('harness/loop/runs', 'harness/loop/PIPELINE_LAST.json', 'harness/loop/PIPELINE_FULL_LAST.json',
               'harness/loop/.PIPELINE_LAST.json.tmp')
S1_ARGV = [sys.executable, 'harness/consensus_guard.py', '--json', 'harness/loop/CONSENSUS_GUARD.json']
GOLINT_ARGV = [sys.executable, '-I', 'harness/kit/golint_extra.py', 'check']   # R36 B354: S2 shadow + SA4006 (offline)
VET_PKGS = ['./p2p/', './blockchain/', './astrobwt/astrobwtv3/', './cmd/dero-miner/', './cmd/dero-miner/dsa/',
            './cmd/dero-miner/gsplit/', './glue/rwc/', './walletapi/rpcserver/', './metrics/', './cmd/derod/', './cmd/derod/rpc/',
            './p2p/nat/', './cmd/explorer/...', './walletapi/...', './cmd/dero-wallet-cli/', './cmd/simulator/',
            './tools/dashboard/', './glue/httpguard/', './globals/', './glue/txcanon/']   # Round 20/22 merge


def stage_key(head, tree, argv, env, gover):
    """sha256 of the five inputs a cacheable stage is a pure function of. Pure."""
    doc = {'head': str(head), 'tree': str(tree), 'argv': [str(a) for a in argv],
           'env': sorted((k, str(v)) for k, v in (env or {}).items()), 'go': str(gover)}
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()


def worktree_tree(root=ROOT, exclude=KEY_EXCLUDE):
    """the git tree id of the WORK TREE (tracked changes, untracked non-ignored files and ignored *.go files), built in
    a temporary index (a copy of the real one, for its stat cache): the real index is never written. KEY_EXCLUDE paths
    are dropped. None when git fails."""
    def g(*a, env=None):
        r = subprocess.run(['git', *a], cwd=root, capture_output=True, text=True, env=env, timeout=600)
        return r.returncode, r.stdout
    rc, idx = g('rev-parse', '--git-path', 'index')
    if rc != 0:
        return None
    real = Path(root) / idx.strip() if not os.path.isabs(idx.strip()) else Path(idx.strip())
    with tempfile.TemporaryDirectory(prefix='stagekey-') as d:
        tmp = os.path.join(d, 'index')
        if real.exists():
            shutil.copyfile(real, tmp)
        env = dict(os.environ, GIT_INDEX_FILE=tmp)
        if g('add', '-A', '--', '.', env=env)[0] != 0:
            return None
        rc, ign = g('ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--', '*.go', env=env)
        ign = [f for f in ign.split('\0') if f]
        if ign and g('add', '-f', '--', *ign, env=env)[0] != 0:
            return None
        g('rm', '-r', '-q', '--cached', '--ignore-unmatch', '--', *exclude, env=env)
        rc, tree = g('write-tree', env=env)
    return tree.strip() if rc == 0 else None


def stage_cache_key(argv, root=ROOT):
    """(key, parts) of one cacheable stage in `root` now; key None when a part cannot be read (no reuse then)."""
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=root, capture_output=True, text=True, timeout=60).stdout.strip()
    tree = worktree_tree(root)
    try:
        gv = subprocess.run(['go', 'version'], cwd=root, capture_output=True, text=True, timeout=60).stdout.strip()
        ge = subprocess.run(['go', 'env', 'GOFLAGS', 'GOEXPERIMENT', 'GOTOOLCHAIN'], cwd=root, capture_output=True, text=True,
                            timeout=60).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        gv = ge = ''
    env = {k: os.environ[k] for k in KEY_ENV if k in os.environ}
    parts = {'head': head, 'tree': tree, 'argv': [str(a) for a in argv], 'env': env, 'go': f'{gv} | {ge}'}
    if not head or not tree or not gv:
        return None, parts
    return stage_key(head, tree, argv, env, parts['go']), parts


def cache_lookup(path, stage, key):
    """the prior PASS record of `stage` under `key`, or None. Pure apart from the read."""
    if not key:
        return None
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None
    hit = ((doc.get(stage) or {}).get(key)) if isinstance(doc, dict) else None
    return hit if isinstance(hit, dict) and hit.get('status') == 'PASS' else None


def cache_record(path, stage, key, parts, status, record):
    """store a PASS of `stage` under `key` (a FAIL or a missing key is never stored); keeps STAGE_CACHE_KEEP per stage"""
    if not key or status != 'PASS':
        return False
    p = Path(path)
    try:
        doc = json.loads(p.read_text())
    except (OSError, ValueError):
        doc = {}
    st = dict(doc.get(stage) or {})
    st[key] = {'status': 'PASS', 'parts': parts, **record}
    doc[stage] = dict(list(st.items())[-STAGE_CACHE_KEEP:])
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + '.tmp')
    tmp.write_text(json.dumps(doc, indent=1, default=str) + '\n')
    os.replace(tmp, p)
    return True


def cached_pass(stage, argv):
    """(key, parts, prior): with --stage-cache, the key of this stage now and its prior PASS (None on a miss); a hit
    records the reuse event (naming the key and the prior record) and the caller returns."""
    if not STAGE_CACHE[0]:
        return None, None, None
    key, parts = stage_cache_key(argv)
    prior = cache_lookup(STAGE_CACHE_FILE, stage, key)
    if prior:
        event(stage, 'PASS', cached=True, key=key, prior={k: prior.get(k) for k in ('run', 'events', 't')},
              **{k: v for k, v in (prior.get('result') or {}).items()})
    else:
        event(stage, 'INFO', cache='miss', key=key or 'unreadable')
    return key, parts, prior


def remember_pass(stage, key, parts, result):
    if STAGE_CACHE[0] and key:
        cache_record(STAGE_CACHE_FILE, stage, key, parts, 'PASS',
                     {'run': TS, 'events': str(EVENTS.relative_to(ROOT)), 't': now(), 'result': result})


# ───────────────────────────── stages ─────────────────────────────
def s1_guard():
    event('guard', 'START')
    # R22: a go_mutate run killed mid-mutation leaves its journal behind and the tree MUTATED (a weakened guard)
    j = HARNESS / 'intel/.go_mutate.journal'
    if j.exists():
        event('guard', 'FAIL', why=f'{j.relative_to(ROOT)} exists: a killed go_mutate run left a source file mutated; '
                                   'run harness/intel/go_mutate.py --only none (it restores) or restore by hand')
        finish(5)
    key, parts, prior = cached_pass('guard', S1_ARGV)     # r31 (B252c): opt-in reuse of an identical PASS
    if prior:
        return
    rc, out, err = sh(S1_ARGV)
    files = [l.strip() for l in out.splitlines() if l.startswith('  ') and 'VIOLATION' not in l]
    if rc != 0:
        event('guard', 'FAIL', output=out[-600:])
        finish(5)
    event('guard', 'PASS', files=files)
    remember_pass('guard', key, parts, {'files': files})


def s2_format():
    event('format', 'START')
    key, parts, prior = cached_pass('format', ['gofmt', '-l', *OWNED] + ['go', 'vet', *VET_PKGS] + GOLINT_ARGV)   # r31 (B252c)
    if prior:
        return
    rc, out, err = sh(['gofmt', '-l', *OWNED])
    if rc != 0 or err.strip():
        # R22: gofmt's exit code and stderr were ignored, so an OWNED file that is missing or does not parse printed
        # nothing on stdout and S2 passed 'gofmt clean'
        event('format', 'FAIL', gofmt_rc=rc, gofmt_err=err[-600:])
        finish(6)
    unformatted = [l for l in out.split() if l != 'blockchain/transaction_execute.go']
    rc, vet_new, vet_err = sh(['go', 'vet', *VET_PKGS], timeout=900)
    msgs = lambda t: sorted({re.sub(r':\d+:\d+:', ':', l) for l in t.splitlines() if l and not l.startswith('#')})
    known = {'blockchain/blockchain.go: unreachable code', 'blockchain/transaction_execute.go: unreachable code',
             'cmd/derod/main.go: unreachable code'}  # pre-existing on 9703e42
    new = [m for m in msgs(vet_new + vet_err) if m not in known]
    if unformatted or new:
        event('format', 'FAIL', unformatted=unformatted, vet_new=new)
        finish(6)
    # ── R36 B354 (lane L4) begin: shadow + staticcheck SA4006 against their upstream baseline (kit/golint_extra.py) ──
    rc, lint_out, lint_err = sh([*GOLINT_ARGV, *VET_PKGS], timeout=900)
    try:
        lint = json.loads(lint_out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        lint = {'refused': f'unreadable output rc {rc}: {(lint_out + lint_err)[-300:]}'}
    if rc != 0 or lint.get('refused'):
        event('format', 'FAIL', golint_rc=rc, golint=lint)
        finish(6)
    # ── R36 B354 end ──
    event('format', 'PASS', gofmt='clean', vet='only the 3 pre-existing "unreachable code" findings', golint=lint)
    remember_pass('format', key, parts, {'gofmt': 'clean', 'vet': 'only the 3 pre-existing "unreachable code" findings',
                                         'golint': lint})


# R35 B378 (HK-03): the whole upstream suites S3 runs (no -race, no -run filter). Before R35 only p2p/ and blockchain/
# ran whole; proof/, cryptography/*, rpc/ and astrobwt/* ran only their NEW_TESTS, so a change that broke an upstream
# test outside the NEW_TESTS regex passed (dvm/, block/, transaction/ run whole under -race in S3c RACE_PKGS).
# Measured 2026-11-25 at nice 15, load1 ~10: every suite green, walls proof 1 s, bn256 1 s, crypto 24 s, rpc 2 s,
# astrobwt 31 s, astrobwt_fast 2 s, astrobwtv3 33 s (about 94 s together).
# R35 w2: the ONE list of full suites; kit/restart_cert.py reads this literal (ast, no import) as its F6 FULL_SUITES.
FULL_PKGS = ('./p2p/', './blockchain/', './proof/', './cryptography/bn256/', './cryptography/crypto/', './rpc/',
             './astrobwt/', './astrobwt/astrobwt_fast/', './astrobwt/astrobwtv3/')
FULL_SUITE_ROOTS = ('proof', 'cryptography', 'rpc', 'astrobwt')


def full_suite_gaps(root=None, pkgs=FULL_PKGS, roots=FULL_SUITE_ROOTS):
    """R35 B378: the package dirs under `roots` that hold a *_test.go but are not in `pkgs` (a new test package there
    would otherwise never run whole), sorted ['./x/y/']. Pure apart from the directory walk."""
    root = Path(root or ROOT)
    have = {f"./{d.relative_to(root).as_posix()}/" for r in roots for d in {t.parent for t in (root / r).rglob('*_test.go')}}
    return sorted(have - set(pkgs))


def skipped_suites(path=None):
    """R35 B378: [{'suite', 'reason', ...}] of KNOWN_TEST_FAILURES.json 'skipped': suites S3 does NOT run, each named
    with its reason, so a skip is booked in the test event instead of being silent ([] when missing)."""
    try:
        d = json.loads(Path(path or KNOWN_FAILURES).read_text())
    except (OSError, ValueError):
        return []
    return [e for e in d.get('skipped') or [] if isinstance(e, dict) and e.get('suite') and e.get('reason')]


def norace_from_tags():
    """R35 (pipeline run 5, 2026-11-25): every registered new test defined in a `//go:build !race` file joins
    NORACE_NEW_TESTS (S3 runs it once without -race). The list was kept by hand, so a new !race file
    (walletapi/rpcserver/r35_payment_proof_sim_test.go) ran under -race, where it does not exist: 'unmatched'.
    The rule is S3a's race_split. Returns {pkg: [names added]}."""
    added = {}
    for pkg, pat in NEW_TESTS.items():
        names = [n for n in str(pat).split('|') if n]
        srcs = [f.read_text(errors='replace') for f in sorted((ROOT / pkg).glob('*_test.go'))]
        _race, norace = race_split(names, srcs)
        new = [n for n in norace if n not in NORACE_NEW_TESTS.get(pkg, [])]
        if new:
            NORACE_NEW_TESTS.setdefault(pkg, []).extend(new)
            added[pkg] = new
    if added:
        event('test', 'INFO', norace_from_build_tag=added)
    return added


def s3_test():
    event('test', 'START')
    gaps = full_suite_gaps()
    if gaps:                                    # R35 B378: a test package nobody listed is a FAIL, never a silent skip
        event('test', 'FAIL', why=f'test packages under {FULL_SUITE_ROOTS} not in FULL_PKGS: {gaps}')
        finish(7)
    res = {}
    norace_from_tags()
    runs = [(pkg, pat, True) for pkg, pat in NEW_TESTS.items()]
    for pkg, names in NORACE_NEW_TESTS.items():  # R23: tests that skip themselves under -race run once without it
        runs = [(p, '|'.join(w for w in pat.split('|') if w not in names), r) if p == pkg else (p, pat, r)
                for p, pat, r in runs]
        runs.append((pkg, '|'.join(names), False))
    # R34 close (pipeline run 5i, 2026-11-23): S3 ran a package's new tests in ONE go test call; ./dvm's 461 alternatives
    # under -race passed alone (TestR34R3RA1PartialFillBounded 2 s) but the call hit its -timeout=840s ('FAIL ./dvm
    # 840.385s', the goroutine dump in that test). Like S3a (FLAKY_CHUNK), each call gets at most FLAKY_CHUNK
    # alternatives and its own 900 s budget; a package's result is the union of its calls.
    for pkg, pat, race in runs:
        if not pat:
            continue
        key = pkg if race else pkg + ' (no -race)'
        res[key] = {'passed': [], 'failed': [], 'unmatched': [], 'calls': 0}
        for part in chunks(pat.split('|')):
            sub = '|'.join(part)
            rc, out, err = sh(['go', 'test', pkg, '-run', sub, '-count=1', *(['-race'] if race else []), '-v'], timeout=900)
            passed = re.findall(r'--- PASS: (\w+)', out)
            failed = re.findall(r'--- FAIL: (\w+)', out)
            # every alternative in the pattern must name a test that ran and passed: `go test -run X` with no match
            # passes vacuously (discovery harness-gaps-06)
            unmatched = [w for w in part if not any(p.startswith(w) for p in passed)]
            r = res[key]
            r['passed'] += passed
            r['failed'] += failed
            r['unmatched'] += unmatched
            r['calls'] += 1
            if rc != 0 or failed or unmatched:
                ok_r, rec = s3_retry(pkg, race, failed, unmatched, out + err)   # r24 (B21): listed flaky tests get a re-run
                r.setdefault('known_flaky', {}).update(rec)
                if not ok_r:
                    event('test', 'FAIL', new_tests=res, why=s3_why(out + err), tail=(out + err)[-800:])
                    finish(7)
                SUMMARY.setdefault('known_flaky', {}).setdefault(pkg, {}).update(rec)
    full = {}
    for pkg in FULL_PKGS:                       # R35 B378: was ('./p2p/', './blockchain/')
        t0 = time.time()
        rc, out, err = sh(['go', 'test', pkg, '-count=1'], timeout=1500)
        full[pkg] = {'rc': rc, 'wall_s': round(time.time() - t0, 1),
                     'tail': (out + err).strip().splitlines()[-1:] if (out + err).strip() else []}
    book = {'full_suites': list(FULL_PKGS), 'skipped': skipped_suites()}   # R35 B378: restart_cert F6 reads these
    bad = {k: v for k, v in full.items() if v['rc'] != 0}
    if bad:
        # rule #28: a red package test is only ours if it is green on the base; check before blaming the change
        wt = Path('/private/tmp') / f'derobase-{TS}'
        sh(['git', 'worktree', 'add', '--detach', str(wt), UPSTREAM_BASE])
        base = {}
        for pkg in bad:
            rc, out, err = sh(['go', 'test', pkg, '-count=1'], cwd=wt, timeout=1500)
            base[pkg] = rc
        sh(['git', 'worktree', 'remove', '--force', str(wt)])
        ours = [p for p in bad if base.get(p) == 0]
        if ours:
            event('test', 'FAIL', new_tests=res, full=full, base_rc=base, **book)
            finish(7)
        event('test', 'PASS', new_tests=res, full=full, note=f'package failures also fail on {UPSTREAM_BASE}: {base}', **book)
        return
    event('test', 'PASS', new_tests=res, full=full, **book)


S3_WHY = re.compile(r'^(--- FAIL: .*|panic: .*|\s+\S+_test\.go:\d+: .*|FAIL\t.*)$', re.M)


def s3_why(text, n=12):
    """r34 (run 5i): the lines that say WHY a go test call failed (--- FAIL, panic:, file_test.go:N: messages, FAIL pkg),
    at most n, in order; the 800-char tail alone kept only a goroutine dump. Pure."""
    return [m.group(1)[:300] for m in S3_WHY.finditer(text or '')][:n]


KNOWN_FAILURES = HARNESS / 'loop/KNOWN_TEST_FAILURES.json'   # r24 (B21): tests known to fail, with evidence
FLAKY_RERUNS, FLAKY_MIN_PASS = 3, 2


def known_failures(path=None):
    """{pkg: {test: class}} from harness/loop/KNOWN_TEST_FAILURES.json ({} when missing: nothing is relabelled)"""
    try:
        d = json.loads(Path(path or KNOWN_FAILURES).read_text())
    except (OSError, ValueError):
        return {}
    out = {}
    for e in d.get('tests') or []:
        if isinstance(e, dict) and e.get('pkg') and e.get('test') and e.get('class') in ('upstream-red', 'flaky'):
            out.setdefault(e['pkg'], {})[e['test']] = e['class']
    return out


def s3_retry_verdict(names, listed, res, broken, first_race=False):
    """r24 (B21): (ok, record) after a failed S3 package run. ok only when there is something to excuse, every failed
    or unmatched name is a LISTED flaky test, and each passed at least FLAKY_MIN_PASS of its FLAKY_RERUNS re-runs
    without a data race (classify_runs puts a racy test in `broken`). r24 verify: a data race in the FIRST run
    (`first_race`) is never excused by clean re-runs (classify_runs' rule, HR20-6: a race in any run is broken). Pure."""
    rec = {n: (res.get(n) or {'pass': 0, 'fail': 0}) for n in names}
    ok = not first_race and bool(names) and all(n in listed for n in names) and all(
        rec[n].get('pass', 0) >= FLAKY_MIN_PASS and n not in broken for n in names)
    return ok, rec


def s3_retry(pkg, race, failed, unmatched, first=''):
    names = sorted(set(failed) | set(unmatched))
    if RACE_MARK.search(first or ''):                    # r24 verify: the first run raced -> FAIL, no re-run
        return s3_retry_verdict(names, set(), {}, [], first_race=True)
    listed = {k for k, c in known_failures().get(pkg, {}).items() if c == 'flaky'}
    if not names or not set(names) <= listed:
        return False, {}
    rc, out, err = sh(['go', 'test', pkg, '-run', '^(' + '|'.join(names) + ')$', f'-count={FLAKY_RERUNS}',
                       *(['-race'] if race else []), '-v'], timeout=900)
    res, _, broken = classify_runs(out + err, FLAKY_RERUNS)
    return s3_retry_verdict(names, listed, res, broken)


# Round 25 (harnesstool dimension): the TestR25* tests this dimension adds (B41: the resolver / chain-swap race;
# harness/kat/test_new_tests_registered_r24.py NT1 requires every TestR<current>* to be registered here).
for _pkg, _pat in {
    './cmd/derod/rpc/': 'TestR25ChainSwapIsRaceFreeWithResolver',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 26 (forensics-classes, rft §0.8.9 B110/B111): the structural-statistics helper (FQ3 shared-commitment census,
# Q-CS1 tree census); none is env-gated (the RAW-blob test skips only when dataset v1 is absent, which S3 never sees).
for _pkg, _pat in {
    './tools/forensics/classstats/': 'TestR26StructStatsDigestsEveryPayload|TestR26CensusCountsEveryTree'
                                     '|TestR26CensusRefusesAnUnnamedStore',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 26 (disclosure-cryptoinfl dimension): the FQ4 structural transcript-binding KAT and its honest-perturbation
# cross-check (B113; no accepted-invalid proof is built), and the B32 partial-history residual pin.
for _pkg, _pat in {
    './cryptography/crypto/': 'TestR26TranscriptBindingPinned|TestR26TranscriptExtractorSeesPlantedChange'
                              '|TestR26HonestPerturbationRefused',
    './walletapi/': 'TestR26V2ProofGuardWindowResidualPinned',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 26 (node-net dimension, dero-rft §7 B99, B102, B103): the TestR26* of p2p/r26_node_net_test.go (none is
# env-gated; the simulator-chain ones skip only under -short, like TestR25ConsensusObsOnSimulatorChain).
for _pkg, _pat in {
    './p2p/': 'TestR26DuplicateRaceCountedNotInsertFailed|TestR26InsertRefusalReason|TestR26RefusalLineCarriesErrorText'
              '|TestR26SyncStrikesDecay|TestR26RelayedBlockForgives|TestR26AcceptedRelayForgivesOnChain'
              '|TestR26TriggerSyncFallsBackToHeldPeers|TestR26TriggerSyncFallbackOrder|TestR26OffendersTopNMatchesFullSort'
              '|TestR26ThreeInvalidPowWithinHalfLifeBan',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 27 (dvm-blockchain, dero-rft §7 B10/B110, R27 sweep): DVM builtin KATs + the offline hash-gas census (dvm/),
# the emission auditor booking a real DVM payout (glue/emission/), the difficulty rule against the observatory's
# vectors (blockchain/). Tests only; none is env-gated.
for _pkg, _pat in {
    './dvm/': 'TestR27BuiltinScalarsKAT|TestR27BuiltinAddressKAT|TestR27BuiltinAssetValueKAT|TestR27BuiltinExistsDelete'
              '|TestR27BuiltinFailuresRevert|TestR27SendAssetToAddressDERO|TestR27SendAssetToAddressToken'
              '|TestR27UpdateSCCode|TestR27BuiltinGasTablePinned|TestR27HashGasCensus',
    './glue/emission/': 'TestR27AuditBooksRealSendAssetToAddress|TestR27AuditBooksRealOverdraftRefund'
                        '|TestR27AuditTokenPayoutOutsideScope',
    './blockchain/': 'TestR27DifficultyCrossImpl|TestR27DifficultyEarlyReturns',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 28 (dvm-blockchain, dero-rft §7 B146/B145/B33 + the R28 sweep's 0 % paths): the chain's SC execution
# (process_transaction_sc) and Prune_Blockchain on a throw-away simulator chain (blockchain/r28_sc_flow_test.go,
# package blockchain_test), the DVM meta codecs / balance keys / RawLoad / RANDOM() KATs and the RANDOM() stream
# against an independent Python implementation (dvm/r28_dvm_kat_test.go), the B19 integer fee rank
# (blockchain/mempool/r28_fee_rank_test.go). Tests only; none is env-gated.
for _pkg, _pat in {
    './blockchain/': 'TestR28SimulatorChainSCInstallCallKAT|TestR28PruneHistoryPreservesStateKAT|TestR28BurnTxNeverVerifiesKAT',
    './dvm/': 'TestR28SCMetaCodecsKAT|TestR28BalanceKeyKAT|TestR28RawLoadKAT|TestR28RandomKAT|TestR28RNDCrossImpl',
    './blockchain/mempool/': 'TestR28FeeRankIsIntegerPerByte',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 27 (group p2p-config, dero-rft §7 B99/B47 + the r26 sweep's 0 % paths and config pins): the TestR27* of
# p2p/r27_p2p_config_test.go, config/r27_consensus_params_test.go, cmd/derod/config_env_r27_test.go and
# cmd/derod/rpc/r27_syncinfo_bans_test.go (none is env-gated; the loopback scenario skips only under -short).
for _pkg, _pat in {
    './p2p/': 'TestR27StrikeDecayIsCounted|TestR27SyncSucceededReportsCleared|TestR27ForgivenessCountedByPath'
              '|TestR27B99CountersOnMetricsFromStart|TestR27SyncHoldLoopbackScenario|TestR27LoadBanListWithReasons'
              '|TestR27BanCleanUpLoopDropsExpiredAndExits|TestR27ConsensusCountersSnapshot',
    './config/': 'TestR27ConsensusConstantsPinned|TestR27SettingsDefaultsPinned|TestR27VersionRules'
                 '|TestR27ConsensusConfigReadOnly',
    './cmd/derod/': 'TestR27ConsensusSettingOverrides|TestR27ConsensusEnvGauge|TestR27ReportConsensusEnvOverrides',
    './cmd/derod/rpc/': 'TestR27SyncInfoBanFields|TestR27SyncInfoBanFieldsFilled',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 28 (group p2p-config, dero-rft §7 B47/B48/B57/B99, ledger L24-21, config documented vs used): the chunk-path
# PoW census (p2p/r28_chunk_pow.go), the deterministic event scenarios (harness/intel/event_scenarios.py reads their
# records), the p2p 0 % sweep and derod's help text vs its code defaults; none is env-gated (the simulator-chain ones
# skip only under -short); each guards gm-r28-p2pcfg-* mutations in harness/intel/go_mutations.json.
for _pkg, _pat in {
    './p2p/': 'TestR28ChunkPowValidCountsAndStops|TestR28ChunkPowCountersOnMetricsFromStart|TestR28ChunkLoopbackScenario'
              '|TestR28ProvenLaneAdmissionScenario|TestR28MemorySourceAccessors|TestR28BlockEncodingsRoundTrip'
              '|TestR28ConnectionPoolCounts|TestR28ConnectionPendingClear|TestR28RttOffsetMath|TestR28BackoffExpires'
              '|TestR28HandleConnectionPanicExits|TestR28SafeLocatePruneTopoWithoutChain|TestR28MalformedObjectRequestsRefused'
              '|TestR28HandshakeFillAndChainHelpers|TestR28PeerListPersistAndRotate|TestR28AccessorsAndOwnBroadcastReport',
    './cmd/derod/': 'TestR28UsageDefaultsMatchCode|TestR28UsageStillParses',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 28d (the community-dev merge, dero-rft §2.17 and §8 R28d plan; rows B177-B181): the chain-sync block list stops
# at an unreadable topo index (p2p, B177), scinvoke carries `fees` (walletapi/rpcserver, B178), the range-proof binding
# census and the Bulletproofs assumption anchors (cryptography/crypto, test files only, B179/B190) and the HF3 replay
# controls at ring 16 (walletapi, !race like its ring-2 original, B181); none is env-gated; each guards a gm-r28d-*
# mutation in harness/intel/go_mutations.json.
for _pkg, _pat in {
    './p2p/': 'TestR28dChainBlockListNoZeroHash|TestR28dChainBlockListUnchangedWithoutErrors',
    './walletapi/rpcserver/': 'TestR28dScInvokeFeesReachTransferParams',
    './cryptography/crypto/': 'TestR28dBindingCensusComplete|TestR28dBindingCensusControls'
                              '|TestR28dAssumptionAnchorsResolve|TestR28dAssumptionAnchorsControls',
    './walletapi/': 'Test_R28d_HF3_Exemption_Ring16',
    './blockchain/': 'TestR28dRegistrationPoWChecks|TestR28dRegistrationPoWChecksControls',  # B182/B186 report-only pin
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
NORACE_NEW_TESTS['./walletapi/'] = NORACE_NEW_TESTS.get('./walletapi/', []) + ['Test_R28d_HF3_Exemption_Ring16']  # r28d: !race file, port 26233
# Round 30 (forensics-genesis-coverage, rft §7 B208: the b182deep2 chain-census decoder; go_mutations gm-r30-gen-*)
for _pkg, _pat in {
    './tools/forensics/b182deep2/': 'TestR30CanonScalarOrderCounted|TestR30CanonPointChecks|TestR30BurnSumAllPayloads'
                                    '|TestR30GenesisBlockCensus|TestR30OnCurveJacobiEqualsEuler',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
# Round 29 decisions (the user's decisions 2026-11-08, dero-rft §7): the pool sorts by milli-unit fee per byte (B19 (a),
# guard construct mempool-milli-fee-rank), derod refuses to start on a consensus env override (B141 (a)), the SC recover
# logs at V(2) Info (B157 (a)); the B144 (a) rpc copy is guarded by the existing TestR28RPCFormatMoneyCopy (switch on).
# None is env-gated; each guards a gm-r29-dc-* mutation in harness/intel/go_mutations.json.
for _pkg, _pat in {
    './blockchain/mempool/': 'TestR29PoolOrdersByMilliFeePerByte',
    './cmd/derod/': 'TestR29RefuseToStartOnConsensusEnvOverride',
    './blockchain/': 'TestR29SCRecoverLogIsVerbosityGated',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 29 wallet-glue (dero-rft §7 B144, B178): the walletapi FormatMoneyPrecision copy uses the exact globals
# implementation (walletapi), and scinvoke's `fees` reaches the pooled tx end to end on a simulator chain
# (walletapi/rpcserver, port 26291); none is env-gated; each guards a gm-r29-wg-* mutation in harness/intel/go_mutations.json.
for _pkg, _pat in {
    './walletapi/': 'TestR29WalletFormatMoneyExactAt12_8_5|TestR29WalletFormatMoneyEqualsGlobals',
    './walletapi/rpcserver/': 'TestR29ScInvokeFeesReachThePoolOnASimulatorChain',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
NORACE_NEW_TESTS['./walletapi/rpcserver/'] = NORACE_NEW_TESTS.get('./walletapi/rpcserver/', []) + ['TestR29ScInvokeFeesReachThePoolOnASimulatorChain']  # r29: the online wallet's sync loop races upstream

# Round 27 (glue-global group: globals clock/amount, glue/rwc nhooyr adapter, glue/emission archive + series payees,
# glue/txprecheck PeekWindow); none is env-gated; each guards a gm-r27-glue-* mutation in harness/intel/go_mutations.json.
for _pkg, _pat in {
    './globals/': 'TestR27TimeOffsetRules|TestR27ClockOffsetRace|TestR27InitNetwork|TestR27GetOffsetIsTheAppliedCorrection|TestR27ParseAmountExact|TestR27FormatMoneyExact'
                  '|TestR27InitializeDataDirAndProxy|TestR27InitializeLogLevelsAndCaller|TestR27RecoverCounts'
                  '|TestR27CryptoRandSource',
    './glue/rwc/': 'TestR27NhooyrWriteHandlesShortWrites|TestR27WriteErrorSurvivesClose|TestR27NhooyrRoundTripMessages'
                   '|TestR27NhooyrReadLimitMatchesServers',
    './glue/emission/': 'TestR27FormulaSupplyBoundedAndGenesis|TestR27CumulativeCountsPayeesSkipsErrors|TestR27SeriesPayeesRoundTrip'
                        '|TestR27SeriesTailWindowOnLineBoundary|TestR27CountSeries|TestR27DirSourceReadsStorefsLayout'
                        '|TestR27TopoMapLen',
    './glue/txprecheck/': 'TestR27PeekWindowGatesRawBodies',
    './cmd/derod/rpc/': 'TestR27SeriesRecordCarriesPayees',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 27 (tools-kats): the -archive reader of glue/emission (0.0% covered before) and tools/emission-audit's first
# tests (payee tally, archive callback, series reader); none is env-gated.
for _pkg, _pat in {
    './glue/emission/': 'TestR27DirSourceBlockFileNewestVersion|TestR27DirSourceBlockAndState'
                        '|TestR27DirSourceTxBothDirsAndErrors|TestR27TopoMapFastsyncShape|TestR27CountSeriesIntactAndTorn',
    './tools/emission-audit/': 'TestR27PayeeTallyCountsVerifiedAndExplained|TestR27ArchiveEachPayeesSegmentsAndCheckpoints'
                               '|TestR27SeriesMainAndHF3Invocation',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 27 (harness-measure, dero-rft §7 B36): the emission series and the archive segment carry the coinbase payee
# counts (glue/emission r27_series_payees_test.go, cmd/derod/rpc r27_emission_series_payees_test.go,
# tools/emission-audit r27_series_payees_test.go; none is env-gated)
for _pkg, _pat in {
    './glue/emission/': 'TestR27CumulativeCountsPayees|TestR27SeriesCarriesPayees',
    './cmd/derod/rpc/': 'TestR27EmissionSeriesCheckpointsCarryPayees',
    './tools/emission-audit/': 'TestR27SeriesReadPayees',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 28 (tools-kats, dero-rft §7 B139 residual, B21): the -archive report (printArchive) and archiveMain end to end on a
# forged topo.map (tools/emission-audit r28_archive_print_test.go); the walletapi credit KAT (r28_simulator_credit_test.go); not env-gated
for _pkg, _pat in {
    './tools/emission-audit/': 'TestR28PrintArchivePayeeAndSeriesLines|TestR28ArchiveMainPrintsPayeeLineEndToEnd',
    # B21: the simulator registration credit the walletapi fixtures are stated against (Test_Payload_TX and
    # Test_Creation_TX_morecheck, red on the pristine base since upstream 39569dee, now pass)
    './walletapi/': 'TestR28SimulatorCreditMatchesChain',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat


# Round 27 (rpc-metrics, dero-rft §7 B132/B143/B100/B104; registered at the R27 merge: the group's patch carried no
# NEW_TESTS block and test_new_tests_registered_r24 NT1 listed these 16 as unregistered). None is env-gated.
for _pkg, _pat in {
    './cmd/derod/rpc/': 'TestR27InvalidParamsNamesTheField|TestR27ParamsHelpers|TestR27ErrorResponsesCountedByCode'
                        '|TestR27TypedRefusalCountersPreregistered|TestR27NameEchoCapKeepsUTF8|TestR27ZeroBlidTextOnUnprunedNode'
                        '|TestR27UntypedRecoversAreCounted|TestR27BanListGauge|TestR27TipHandlersOnSimulator'
                        '|TestR27DocumentedMetricsExist',
    './metrics/': 'TestR27ExpositionChecker|TestR27WritePrometheusIsValid|TestR27DiskUsageAccessors',
    './rpc/': 'TestR27ArgumentsLookups|TestR27ArgumentsPack|TestR27AddressHelpers',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 28 (glue-global, dero-rft §7 B144/B147, L24-25, N28-07): globals pinned by tests (b147_landed switch), the
# rpc FormatMoney copy, the cryptography/ verify-path guards, the glue consensus citations, precheck on mainnet txs and
# the wasm wallet transport. Left out: TestR28WasmInnerLargeReply (js/wasm build, opt-in: the registered
# TestR28WasmWalletTransportLargeReply runs it under node). Fuzz targets run their seed corpora.
for _pkg, _pat in {
    './globals/': 'TestR28ExactMoneyOracle|TestR28FormatMoneyAgreesBelowTheDefectRegion|TestR28FormatMoneyDefectRegion'
                  '|TestR28ParseAmountAgreementAndRoundTrip|TestR28ParseAmountDefectsPinned'
                  '|TestR28ParseAmountLongExponentBounded|TestR28GetOffsetSignPinned|TestR28ParseValidateAddressNetworks'
                  '|TestR28LoggerWithAndStackTrace',
    './rpc/': 'TestR28RPCFormatMoneyCopy',
    './cryptography/crypto/': 'TestR28VerifyRefusesMismatchedStatement|TestR28VerifyRefusesWrappedOpenValue'
                              '|TestR28VerifyParityStagePinned|TestR28InnerProductLengthGuard',
    './glue/rwc/': 'TestR28WasmWalletTransportLargeReply',
    './glue/txprecheck/': 'TestR28ConsensusCitationsHold|TestR28PrecheckAdmitsEveryMainnetTx|TestR28PrecheckByteSweep'
                          '|FuzzR28PrecheckDecodedNoPanic',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat


# Round 28 (rpc-metrics, dero-rft §7 B42/B43/B51/B61 + the R28 sweep: /metrics HELP/TYPE from the metric registry,
# rpc/ and metrics/ zero-coverage functions, error bodies written outside jrpc2). None is env-gated; the B51 A/B
# (TestR28DecoySlackAB) is opt-in (R28_DECOY_TREE) and deliberately not registered.
for _pkg, _pat in {
    './metrics/': 'TestR28RegistryLoads|TestR28AnnotateAddsHelpAndType|TestR28WritePrometheusAnnotated'
                  '|TestR28DumpImportURLAndJob|TestR28DumpMetricsLoop',
    './rpc/': 'TestR28DataTypeAndArgumentString|TestR28ArgumentUnmarshalJSON|TestR28EntryProcessPayloadAndString'
              '|TestR28WalletFormatMoney',
    './cmd/derod/rpc/': 'TestR28HTTPLayerErrorBodiesCounted|TestR28GetInfoTxPoolUnmined|TestR28MetricsPageFullyRegistered'
                        '|TestR28TopoEqualsHeightAndAltBlockMiners|TestR28DecoyWindowEqualsUpstreamAboveFloor',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 29 live-observability (dero-rft §7 B152, B175, B176): the lazily created families are on a fresh page at 0
# with their closed label sets, a family with its own HELP and no TYPE gets the registry TYPE, and the jhttp bridge's
# own error answers are JSON-RPC bodies counted by code. None is env-gated; each guards a gm-r29-lo-* mutation.
for _pkg, _pat in {
    './metrics/': 'TestR29OwnHelpWithoutTypeGetsRegistryType|TestR29EveryTypedFamilyHasTypeOnThePage',
    './p2p/': 'TestR29LazyP2PFamiliesVisibleAtZero|TestR29BusyMethodsAreTheHeavyCallSites'
              '|TestR29BroadcastFailReasonsClosedSet',
    './cmd/derod/rpc/': 'TestR29LazyFamiliesOnAFreshPage|TestR29OrphanedReasonsAreResolveFates'
                        '|TestR29BridgeParseErrorCountedAsJSONRPC|TestR29BridgeErrorText',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 29 cd-residue (dero-rft §7 B190): the r29 assumption table's anchors resolve against IN-7/IN-8 and the
# controls R1-R7 catch a moved or broken anchor (cryptography/crypto/r29_assumption_anchors_test.go, test file only);
# not env-gated; guards gm-r29-cd-a15-u-term and gm-r29-cd-a20-mu-line-moved
for _pkg, _pat in {
    './cryptography/crypto/': 'TestR29AssumptionAnchorsResolve|TestR29AssumptionAnchorsControls',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 29 (forensics, dero-rft §7 B110): -archive -sc-blocks-out, the SC-payout export over run C's range
# (tools/emission-audit r29_sc_export_test.go); not env-gated
for _pkg, _pat in {
    './tools/emission-audit/': 'TestR29SCBlockExport',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 30 miner (dero-rft §7 B26, B27, B239, B237, §8 L-C2): stale_sha_skipped excluded from the reported H/s (miner-level
# counter, monotonic across engine restarts), the P/E CPU split (proc_pid_rusage v6), the 0-allocation split sort path,
# the shm layout golden file the resource_intel shm preflight reads, the DSA_PROF share arithmetic, and the branch-free
# two-list merge: bit-exact vs the r29 merge and the Go twin, DEFAULT OFF (DERO_DSA_MERGE=bf) until the quiet-window ABBA.
# The bench tests (TestR30SortRateBench, TestR30DSAProfile) are env-gated and skip here: harness/pipeline/quiet_window.py.
for _pkg, _pat in {
        './cmd/dero-miner/': 'TestR30StaleSHATrackerMonotonic|TestR30HsFieldsExcludeStale|TestR30MetricsExportStaleAndPE'
                             '|TestR30PEFields|TestR30MachTicks|TestR30PECPUTimeReal|TestR30StatusLoopReportsEffective'
                             '|TestR30SplitSortPathZeroAlloc|TestR30MergeVariantDefaultOff|TestR30ProfShares'
                             '|TestR30TotalWindowStep|TestR30StaleSHAFrom',   # r30 merge: the miner verifier's B26 window tests
        './cmd/dero-miner/dsac/': 'TestR30MergeVariantBitExact',
        './cmd/dero-miner/gsplit/': 'TestR30ShmLayoutGolden',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# r30 merge (closed-loop run 5 race FAIL, rft §7 B251): the R28 SC-flow KAT rebuilds a tx whose wallet build hit the
# upstream 240-bit retry panic (an SC-install txid artefact); the retry helper's own test
NEW_TESTS['./blockchain/'] = f"{NEW_TESTS['./blockchain/']}|TestR30BuildRetry240Bits"
# r31 Part B dimension 3 (node; rft §7 B269 (a)-(c), DF-error-paths / DF-fuzz-coverage triage and fixes)
for _pkg, _pat in {
        './p2p/': 'TestR31FutureSkewAttributedPerPeer|TestR31IncomingBlockFailureLinePseudonymous'
                  '|TestR31FutureTimestampLogHygieneOnChain|TestR31TLSKeyGenErrorChecked|FuzzR31ParseIPNoError',
        './cmd/derod/rpc/': 'TestR31GetworkTLSKeyGenErrorChecked',
        './blockchain/': 'TestR31TopoSearchPinsDiscardedReads'}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 31 dimension 1, cryptography (rft §7 B278, B283): the primitives census. bn256 / crypto tests PIN today's decoder
# classes, constants, hash labels and randomness sources (consensus code unchanged, S1); the walletapi tests cover the
# wallet-side key checks (open key consistency, canonical keys in receiver payment proofs). Fuzz targets run their seeds.
for _pkg, _pat in {
        './cryptography/bn256/': 'TestR31Bn256ConstantsKAT|TestR31ScalarOrderReduction|TestR31GfpUnmarshalModulusCheck'
                                 '|TestR31Bn256DecodeClassCensus|TestR31CompressedDecodeClassCensus|FuzzR31Bn256Decoders',
        './cryptography/crypto/': 'TestR31HashLabelsKAT|TestR31PointTextDecodeCensus|TestR31StatementTruncationPinned'
                                  '|TestR31PanicDecodersPinned|TestR31TextDecodersDiscardHexErrorPinned'
                                  '|TestR31RandomnessSourceCensus|FuzzR31CryptoTextDecoders|FuzzR31NonceBalanceDecoders',
        './walletapi/': 'TestR31WalletOpenRefusesInconsistentKeys|TestR31PaymentProofRefusesNonCanonicalKey',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# r31 dvm (rft §7 B288-B292, D-21 non-consensus): the sc_* /metrics families (glue/dvmobs, fed by logger lines only) end to
# end on a simulator chain, the VM guard KATs (compute / storage gas, revert conservation), the B292 MIN/MAX pin, the DVM
# fuzz targets (seeds run as KATs here) and the wallet scinvoke size budget
for _pkg, _pat in {
        './glue/dvmobs/': 'TestR31DVMObsClassify|TestR31DVMObsCounters|TestR31DVMObsHistograms|TestR31DVMObsHandlerNeverPanics'
                          '|TestR31DVMObsSinkForwarding|TestR31DVMObsMessagesPinned|TestR31DVMObsCoreEnabledParity',
        './blockchain/': 'TestR31DVMMetricsChainFlow',
        './dvm/': 'TestR31MinMaxSecondArgPinned|TestR31GasComputeLimitKAT|TestR31GasStorageKAT|TestR31SimulatorRevertConservationKAT'
                  '|FuzzR31ParseSmartContract|FuzzR31VariableUnmarshalBinary|FuzzR31SCMetaUnmarshal|FuzzR31ExecuteUnderGasLimit',
        './walletapi/rpcserver/': 'TestR31ScInvokeSCDATABound',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
OWNED += ['glue/dvmobs/dvmobs.go', 'glue/dvmobs/r31_dvmobs_test.go', 'blockchain/r31_dvm_metrics_test.go', 'dvm/r31_dvm_test.go',
          'dvm/r31_fuzz_test.go', 'walletapi/rpcserver/rpc_scinvoke.go', 'walletapi/rpcserver/r31_scinvoke_bound_test.go']
VET_PKGS += ['./glue/dvmobs/']

# r31 dimension 2 (security + rpcws + wallet, dero-rft §8 R31 item 2): B280 budget-census DERO.Subscribe events cap, the
# reorg record keep-aside error, and the fuzz targets of the five decoders the fuzz-coverage detector found unreached
# (rpc/ test files only: rpc/ stays consensus-guarded). Not env-gated; each guards a gm-r31-d2-* mutation.
for _pkg, _pat in {
    './cmd/derod/rpc/': 'TestR31SubscribeEventsCap|TestR31ReorgCorruptAsideErrorReported',
    './rpc/': 'FuzzR31NewAddressFromCompressedKeys|FuzzR31ArgumentUnmarshalJSON',
    './p2p/': 'FuzzR31ParseAddress',
    './walletapi/': 'FuzzR31DecodeEncryptedBalance',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# r31 dimension 6 (forensics + disclosure + cryptosupply; rft §7 B281 B284 B111): the value-site KATs of
# process_transaction / process_transaction_sc, the seeded fuzz targets of the 4 unfuzzed cryptosupply decoders, the
# auditor's truncated-proof refusal, the pin of transaction.go:321, and the B111 key set-diff helper. Fuzz targets run
# their seed corpora.
for _pkg, _pat in {
        './blockchain/': 'TestR31ValueSiteRegistrationGrant|TestR31ValueSiteTransferAddsCommitments|TestR31ValueSiteSCFeesAndBurn|TestR31ValueSiteColonSCIDInstallNeverCommits',
        './glue/emission/': 'FuzzR31SeriesDecoders|TestR31SeriesDecoderVerdicts|FuzzR31DecodeTx|TestR31DecodeTxVerdicts'
                            '|TestR31DecodeTxRefusesTruncatedProof',
        './transaction/': 'FuzzR31UnmarshalProofs|TestR31UnmarshalProofsRealBody|TestR31DeserializeUnknownTypePanics',
        './tools/forensics/keydiff/': 'TestR31KeyDiffLeavesTheUnregisteredKey|TestR31KeyDiffReadsRegkeysAndRefusesALiveStore|TestR31KeydiffRefusesLiveDatadir',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# Round 31 dimension 7 (dero-rft §8 R31 Part B item 7; detector error-paths findings of the harness area): the UDP
# delay tool resolves its flags with errors, the explorer refuses a non-hex daemon blob; each guards a gm-r31-d7-*
# mutation in harness/intel/go_mutations.json. Neither is env-gated.
for _pkg, _pat in {
        './cmd/r18udpdelay/': 'TestR31UdpdelayResolvePair',
        './cmd/explorer/explorerlib/': 'TestR31ExplorerDecodeHexBlob',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat

# r32 (dero-game-theory-rft; D-GT-1..7; non-consensus: tests + the simulator's opt-in getwork + the gt-wallet tool): the
# three mechanism contracts executed in the DVM, the reward-split pins on the real functions, the simulator getwork
# refusal and the gt-wallet guards
for _pkg, _pat in {
        './dvm/': 'TestR32GTAttestHonestUnchallenged|TestR32GTAttestFalseClaimRejected|TestR32GTAttestHonestChallengedUpheld'
                  '|TestR32GTAttestNoJurorsUpholds|TestR32GTAttestGuards|TestR32GTServiceRebate|TestR32GTPrizeRound'
                  '|TestR32GTPrizeFairnessAndBoost|TestR32GTGasBound'
                  '|TestR32aAuditHonestRound|TestR32aAuditCopyAttack|TestR32aAuditWrongAnswerCarry'   # r32a gt_audit (M4)
                  '|TestR32aAuditMajorityDispute|TestR32aAuditSponsorNoReveal|TestR32aAuditGuards'
                  '|TestR32aSimulatorQuietWithoutDebug',   # r32a D-41: the gas-estimate simulator prints nothing without --debug
        './blockchain/': 'TestR32_RewardConstants|TestR32_CalcBlockReward|TestR32_CalcSupply|TestR32_SplitNoFees|TestR32_SplitFeesLeftoverToIntegrator|TestR32_IntegratorAlsoMines|TestR32_SplitPreHF2Era|TestR32_FeeFloor|TestR32_DifficultyLiveTriple',
        './cmd/simulator/': 'TestR32SimulatorGetworkRefusal',
        './cmd/gt-wallet/': 'TestR32GTWalletDaemonGuard|TestR32GTWalletFileGuard|TestR32GTWalletBanGuard|TestR32GTWalletIsRegistered',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
OWNED += ['dvm/r32_gametheory_test.go', 'blockchain/r32_reward_split_test.go', 'cmd/simulator/r32_getwork_bind_test.go',
          'cmd/gt-wallet/main.go', 'cmd/gt-wallet/main_test.go']
VET_PKGS += ['./cmd/gt-wallet/']

# r33 (dero-game-theory-rft §8.1-§8.3; non-consensus: DVM tests of the six contracts, the block-proof probe, the
# audit regressions, the invariant verification, W4/W6/W7, and the miner's --game-tag)
for _pkg, _pat in {
        './dvm/': 'TestR33AuditA01ReinitByAnyone|TestR33AuditA01PrizeReinitDrain|TestR33AuditA01ServiceReinitEpochDrain|TestR33AuditA12AnonymousSigner|TestR33AuditA02StakeReuse|TestR33AuditA07SelfChallenge|TestR33AuditA08CommitCopy|TestR33AuditA11ZeroWeightDivZero|TestR33AuditA17ClaimsUnbound|TestR33AuditA09UnchallengedWindow|TestR33AuditA03SettleLineLimit|TestR33AuditA03SettleGriefSweep|TestR33AuditA03SettleStorageGas|TestR33AuditA03Timeout|TestR33AuditA04SybilMajority|TestR33AuditA05PrizeWithhold|TestR33AuditA06PrizeSybilFill|TestR33AuditA14RevealWindows|TestR33PrizeDraw64|TestR33AuditA10ServiceSponsorStuck|TestR33AuditA16Submitter|TestR33AuditA13Deposits|TestR33AuditA15Bounds|TestR33AuditConservationAttest|TestR33AuditConservationService|TestR33AuditConservationPrize|TestR33AuditConservationAudit|TestR33Beacon|TestR33BlockProofVerifiesRealMainnetBlocks|TestR33PoolHonestEpoch|TestR33PoolProofGuards|TestR33PoolStakeBoostAndLock|TestR33PoolSplitNeutral|TestR33PoolChainBack|TestR33PoolLateClaimRefused|TestR33VerifyAttestAccess|TestR33VerifyAttestOutcomes|TestR33VerifyAttestRandom|TestR33VerifyAttestLivenessSilentJuror|TestR33VerifyAttestBounds|TestR33VerifyAuditAccess|TestR33VerifyAuditRandom|TestR33VerifyAuditLiveness|TestR33VerifyAuditBounds|TestR33VerifyBeaconAccess|TestR33VerifyBeaconRandom|TestR33VerifyBeaconBounds|TestR33VerifyPoolRandom|TestR33VerifyPoolBurn|TestR33VerifyPoolInitializeDeposit|TestR33VerifyPoolBounds|TestR33VerifyPoolWeightsAndCap|TestR33VerifyPoolAccess|TestR33VerifyPrizeAccess|TestR33VerifyPrizeRandom|TestR33VerifyPrizeRefreeze|TestR33VerifyPrizeBounds|TestR33VerifyServiceAccess|TestR33VerifyServiceRandom|TestR33VerifyServiceRollLiveness|TestR33VerifyServiceLivenessSilentPayer|TestR33VerifyServiceSweepGuards|TestR33VerifyServiceBounds|TestR33WBAuditBriberyW4|TestR33WBFrontRunProveBlockW6a|TestR33WBFrontRunProveParentW6a|TestR33WBRegisterRaceW6b|TestR33WBBeaconPublishW6c|TestR33WBAuditCommitCopyW6d|TestR33WBOwnAssetCounterW7|TestR33TagVector',
        './cmd/dero-miner/': 'TestR33GameTagLandsInFlags',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
OWNED += sorted(__import__('glob').glob('dvm/r33_*_test.go')) + ['cmd/dero-miner/gametag.go', 'cmd/dero-miner/gametag_test.go']

# r34 (dero-game-theory-rft R34; registered at the R34 integration from the workstream REGISTER lists): every TestR34*
# the merged branches add (contracts v3 / v2 DVM tests, re-audit regressions, DVM robustness + differential, rpc-wallet
# preflight / idempotency / GetSC paging, the isolated testnet, per-SCID metrics, SC encoding pins). The !race simulator
# chain test is in NORACE_NEW_TESTS (the upstream wallet sync race, as in r29).
for _pkg, _pat in {
        './cmd/derod/': 'TestR34ConfigureSCMetrics|TestR34TestnetGetworkWarning|TestR34TestnetPlanParsesWithDerodUsage',
        './cmd/derod/rpc/': 'TestR34GetSCMalformedScidRefused|TestR34GasEstimateFidelity|TestR34GasEstimateScidArgs'
                            '|TestR34GasEstimateNextBlockHeight|TestR34GetSCInstalledField|TestR34GasEstimateRevertLineAndGas'
                            '|TestR34GasEstimateNoStackInError|TestR34SanitizeDvmError|TestR34ReturnMarkedCopyLeavesOriginal'
                            '|TestR34GasEstimateDuplicateBurnRefused|TestR34GetSCPagingEqualsFullListing'
                            '|TestR34GetSCPagingRefusals|TestR34GetSCPagingDefaultAndMethodTable|TestR34GetSCStoreErrorNotOK',
        './cmd/gt-wallet/': 'TestR34GTWalletRegisteredDaemonDown|TestR34GTWalletDaemonNetwork|TestR34GTWalletRPCLoginFromEnv',
        './config/': 'TestR34TestnetPortsPinned|TestR34SeedNodesPinned|TestR34SCLimitsPinned',
        './dvm/': 'TestR34AuditAttestFreeVeto|TestR34AuditAttestSlotFill|TestR34AuditAttestNoWindowFloor'
                  '|TestR34AuditAttestMaxstakeBypass|TestR34AuditAttestForeignAssetStuck'
                  '|TestR34AuditAttestReplayAndAnon|TestR34AuditGtAuditSponsorFreeOption|TestR34AuditGtAuditSlotSquat'
                  '|TestR34AuditGtAuditTimeoutPreempt|TestR34AuditGtAuditCommitAmbiguity|TestR34AuditGtAuditStrayAsset'
                  '|TestR34AuditGtAuditInstallDepositRefused|TestR34AuditGtAuditRevealForOther'
                  '|TestR34AuditBeaconAssetStuck|TestR34AuditBeaconAnonInstall|TestR34AuditBeaconAccess'
                  '|TestR34AuditBeaconOverwrite|TestR34AuditBeaconCounters|TestR34AuditBeaconGasFee'
                  '|TestR34AuditPoolAltParseRefuted|TestR34AuditPool128TxUnprovable|TestR34AuditPoolRolloverSteering'
                  '|TestR34AuditPoolProveBeforeRegister|TestR34AuditPoolSetMcountBricks|TestR34AuditPoolAssetStuck'
                  '|TestR34AuditPoolAnonymous|TestR34AuditPoolFarFutureFund|TestR34AuditPoolR33FixesHold'
                  '|TestR34AuditPrizeWithholdAboveBond|TestR34AuditPrizeSybilFillAboveFees|TestR34AuditPrizeCommitCopy'
                  '|TestR34AuditPrizeStrayAsset|TestR34AuditPrizeR33FixesHold|TestR34AuditSvcFrontRunAttribution'
                  '|TestR34AuditSvcSetMATSwapTheft|TestR34AuditSvcMinmatZeroPermanentBoost|TestR34AuditSvcStrayAssets'
                  '|TestR34AuditSvcShortClaimWindow|TestR34AuditSvcRollSnipe|TestR34AuditSvcScaledPathRounding'
                  '|TestR34AuditSvcCheckWrapArgsAndGas|TestR34BeaconV2FixAssetSweep|TestR34BeaconV2FixHistory'
                  '|TestR34BeaconV2FixSubscribePseudonym|TestR34BeaconV2FixOwnership|TestR34BeaconV2Random'
                  '|TestR34DiffParse|TestR34DiffPoolProveBlock|TestR34DiffAuditSettle|TestR34DiffMicro'
                  '|TestR34DiffRandomExpressions|TestR34CacheConcurrent|TestR34DiffEdges|TestR34DiffCorpus'
                  '|TestR34SimulatorFidelityPins|TestR34EstimateIgnoresStorageLimit|TestR34PoolV3Fix128Tx'
                  '|TestR34PoolV3AltParseRefuted|TestR34PoolV3FixRolloverTarget|TestR34PoolV3FixProveBeforeRegister'
                  '|TestR34PoolV3FixSetMcount|TestR34PoolV3FixAssetSweep|TestR34PoolV3FixAnonymousProver'
                  '|TestR34PoolV3FixFundHorizon|TestR34PoolV3FixProverFee|TestR34PoolV3ChunkProof|TestR34PoolV3Random'
                  '|TestR34PoolV3SplitNeutral|TestR34PoolV3BurnLocked|TestR34PoolV3GasBudget'
                  '|TestR34RobustScenarioListComplete|TestR34RobustReplayScenarios|TestR34RobustTranscriptDeterminism'
                  '|TestR34RobustCommitOrderIndependent|TestR34RobustBuiltinComputeGasCharged'
                  '|TestR34RobustStorageGasPerWrite|TestR34RobustStorageWriteSitesCharged'
                  '|TestR34RobustRecoverSitesPinned|TestR34RobustMalformedSourceNoCrash'
                  '|TestR34RobustMalformedArgsNoCrash|TestR34RobustGTB7OwnAssetSanityPinned'
                  '|TestR34V3AttestFreeVetoCostly|TestR34V3AttestSlotFill32|TestR34V3AttestWindowFloor'
                  '|TestR34V3AttestMaxstakeCap|TestR34V3AttestSweepAsset|TestR34V3AttestLateChallengeCommitWindow'
                  '|TestR34V3AttestOutcomesConserve|TestR34V3AttestAnon|TestR34V3SvcFrontRunAttribution'
                  '|TestR34V3SvcSetMATSwap|TestR34V3SvcMinmatFloor|TestR34V3SvcStrayAssets|TestR34V3SvcClaimWindow'
                  '|TestR34V3SvcSponsorRefund|TestR34V3SvcWrapArgsAndGas|TestR34V3SvcRandom'
                  '|TestR34V3AttestTieEscapeClosed|TestR34V3AttestReClaimCap|TestR34V3AttestTieGas32'
                  '|TestR34V3PrizeWithholdCapped|TestR34V3PrizeSybilFillCapped|TestR34V3PrizeCommitBound'
                  '|TestR34V3PrizeStrayAssetAndCommitCase|TestR34V3PrizeGuards|TestR34V3PrizeInvariants'
                  '|TestR34V3PrizeGuardSweep|TestR34V3CommitVector'
                  '|TestR34V3PrizeMatFixedForStakes'
                  '|TestR34V31PrizeOwnerWithholdNotFree|TestR34V31PrizeOwnerSybilFillNotFree'
                  '|TestR34V31PrizeSetMATZeroRefused|TestR34AttestJurorBriberyPE'
                  '|TestR34R3AttestTieVetoCostsGriefer|TestR34R3AttestTieEscapeClosed'
                  '|TestR34R3AttestJurorlessChainRestarts|TestR34R3AttestRestartGuards'
                  '|TestR34R3AttestTieEveryChallengerPays|TestR34R3AttestTieGas32|TestR34R3GtAuditSybilFillRR201'
                  '|TestR34R3GtAuditPartialFillResidual|TestR34R3GtAuditEfeeRounding'
                  '|TestR34R3GtAuditDisputeSpoofRR202|TestR34R3PortAuditSponsorFreeOptionClosed'
                  '|TestR34R3PortAuditSlotSquatCosts|TestR34R3PortAuditNoTimeoutPreempt'
                  '|TestR34R3PortAuditCommitUnique|TestR34R3PortAuditSweepAsset'
                  '|TestR34R3PortAuditInstallDepositRefused|TestR34R3PortAuditRevealForOther'
                  '|TestR34R3PortAuditGuards|TestR34R3PortAuditInvariants|TestR34R3PortAuditGuardSweep'
                  '|TestR34R3PortV31AuditCarryDrainClosed|TestR34R3PortV31AuditSquatNeverFree'
                  '|TestR34R3GtAuditWrongAnswerResidual|TestR34R3PortCommitVector|TestR34R3RA1PartialFillBounded'
                  '|TestR34R3ReauditAttest1TieGriefRatioUnbounded|TestR34R3ReauditAttest1SlotFillResidual'
                  '|TestR34R3ReauditAttest1CommitNotBoundToSCID|TestR34R3RA1PartialFillStillOpen'
                  '|TestR34R3RA1SquatIsFree|TestR34R3RA1CeilRoundingFloorFix|TestR34R3RA1EdgesHold'
                  '|TestR34R3RA2SquatFreeWithAnswer|TestR34R3RA2LegacyDepositRefused'
                  '|TestR34R3RA2GuaranteedShareRandom',
        './glue/dvmobs/': 'TestR34SCIDCallsGasReverts|TestR34SCIDCardinalityBounded|TestR34SCIDConfigFromEnv'
                          '|TestR34SCIDExposition',
        './glue/txcanon/': 'TestR34SCDATAPadIsNonCanonicalButEquivalent',
        './testnet/': 'TestR34PlanIsIsolated|TestR34CheckRefuses|TestR34PlanRefuses|TestR34ReservedCoversConfigDefaults',
        './testnet/gt-testnet/': 'TestR34GtTestnetPlanAndRefusals',
        './transaction/': 'TestR34SCTxRoundTrip|TestR34SCDATALengthBound|TestR34SCDATATrailingBytes|TestR34SCDATADuplicateArgs'
                          '|TestR34SCDATANoSizeBoundHere',
        './walletapi/': 'TestR34AmountsRequiredOverflow|TestR34TransferPayload0RefusesOverflow|TestR34NoStdoutOnTransferPath',
        './walletapi/rpcserver/': 'TestR34WalletPreflightIdempotencyOnASimulatorChain|TestR34PreflightParams|TestR34PreflightCheckFee'
                                  '|TestR34Options|TestR34IdempotencyStore|TestR34HandlerPanicHasNoStack'
                                  '|TestR34BuildAndSendBothSendsFailReturnsError|TestR34BuildAndSendSecondTryAcceptedReturnsItsTxid'
                                  '|TestR34BuildAndSendBuildErrorAtOnce',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
NORACE_NEW_TESTS.setdefault('./walletapi/rpcserver/', []).append('TestR34WalletPreflightIdempotencyOnASimulatorChain')
# r34 execution: the D-GT-44 install storage-gas cap for every contract (the GT-B45 mainnet replay is an opt-in harness,
# env-gated by DERO_R34_REPLAY_DATADIR: never registered, test_new_tests_registered_r24 NT1)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34InstallCapEveryContract|TestR34InstallCapPlantedOversized|TestR34InstallCapHelpersEnforce"
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34GasCensusVersioned"   # r34 close GT-B58 (playbooks workstream)
# r34 integration (child rft D-GT-49/53, GT-B69/B78): the WS2 watcher / sponsor drills and the WS5 gt_pool v4 tests
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34WatchDrill|TestR34SponsorPreflight|TestR34PoolV4InstallAndBounds|TestR34PoolV4TiersDecayExpiry|TestR34PoolV4UnlockRules|TestR34PoolV4TierTransfer|TestR34PoolV4SplitNeutral|TestR34PoolV4StakeNoWorkAndCap|TestR34PoolV4LkbOverflowRefused|TestR34PoolV4ProofPathsIdentical|TestR34PoolV4Random|TestR34PoolV4SimPreflight|TestR34PoolV4GasBudget|TestR34PoolV4NoRetroactiveExtension|TestR34PoolV4OperatorNeutralDrill"
# r34c (child rft GT-B42/B43/B44/B59/B60): gt_attest v4 (gametheory/contracts/r34/gt_attest_v4.bas) regressions, the
# v3 headroom PoC and the v4 watcher drill (the v3 PoCs TestR34R3ReauditAttest1* are registered with loop 3)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34CAttestV3HeadroomPoC|TestR34CAttestV4TieOneToOne|TestR34CAttestV4EscalationKeptOnReject|TestR34CAttestV4UncappedChallengers|TestR34CAttestV4FinalizeGasFlat|TestR34CAttestV4CommitBoundToSCID|TestR34CAttestV4CommitVector|TestR34CAttestV4Outcomes|TestR34WatchDrillV4"
# r34c audit round 1 (AUD-ATT4-R1-01..08): dvm/r34c_attest_v4_r1_test.go, the regressions of the fixed findings and
# the bounds of the ACCEPTED ones
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34CAttestV4R1MinFrom|TestR34CAttestV4R1ChallengerFor|TestR34CAttestV4R1FirstChallengerFloor|TestR34CAttestV4R1OwnMatRefused|TestR34CAttestV4R1ChallengerListUsed|TestR34CAttestV4R1TieWarBounded|TestR34CAttestV4R1BurnedAndTreasuryBounded|TestR34CAttestV4R1CarriedResiduals"
OWNED += [f for f in ['dvm/r34c_attest_v4_r1_test.go'] if f not in OWNED]
# r34c audit round 2 (AUD-ATT4-R2-01..04): dvm/r34c_attest_v4_r2_test.go, the regressions of the four fixed findings
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34CAttestV4R2SameBlockFrontRun|TestR34CAttestV4R2MinFromBounded|TestR34CAttestV4R2SidecarEachFormula|TestR34CAttestV4R2NoDeadIncKey"
OWNED += [f for f in ['dvm/r34c_attest_v4_r2_test.go'] if f not in OWNED]
# r34d audit round 3 (AUD-ATT4-R3-01..04): dvm/r34d_attest_v4_r3_test.go, the regressions of the four fixed findings
# (the auditor's PoCs TestR34CAuditAttestR3SelfJuryRecoversPool / TestR34CAuditAttestR3DeadRzKey turned around)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34DAttestV4R3SelfJuryBound|TestR34DAttestV4R3NoDeadRzKey|TestR34DAttestV4R3FinalizeGasStated|TestR34DAttestV4R3Freshness"
OWNED += [f for f in ['dvm/r34d_attest_v4_r3_test.go'] if f not in OWNED]
# r34d audit round 4 (AUD-ATT4-R4-01..02): dvm/r34d_attest_v4_r4_test.go, exact juror payout + maxmb = 9 (M1), each
# with a planted mutant that must be reported; the auditor's refuted checks kept as a regression
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34DAttestV4R4FallbackExact|TestR34DAttestV4R4MaxmbNormalSlots|TestR34DAttestV4R4RefutedChecks"
OWNED += [f for f in ['dvm/r34d_attest_v4_r4_test.go'] if f not in OWNED]
# r34d audit round 5 (closure round 2, AUD-ATT4-R5-01): dvm/r34d_attest_v4_r5_test.go, the per-claim challenge capital
# bound maxcb (three planted mutants must be reported); the auditor's refuted checks kept as a regression
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34DAttestV4R5ChallengeCapitalBounded|TestR34DAttestV4R5RefutedChecks"
OWNED += [f for f in ['dvm/r34d_attest_v4_r5_test.go'] if f not in OWNED]
# r34e audit round 6 (closure round 3, AUD-ATT4-R6-01..03): dvm/r34e_attest_v4_r6_test.go, the sidecar's install
# storage gas, challenger lock and claimant-bond bound each measured and pinned (the round-5 sentence must be reported)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34EAttestV4R6InstallGasStated|TestR34EAttestV4R6ChallengeLockStated|TestR34EAttestV4R6ClaimBondStated"
OWNED += [f for f in ['dvm/r34e_attest_v4_r6_test.go'] if f not in OWNED]
# r34 closure (child rft GT-B41/B50/B59/B80/B83): gt_audit v3.4 (gametheory/contracts/r34/gt_audit_v34.bas): the slot
# price, the floor entry fee, the stated limits R3/R4 bounded, the PoW-gated Enter and the DVM sim pre-flight
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34V34SquatPriced|TestR34V34EfeeFloor|TestR34V34DisputeSpoofBounded|TestR34V34SponsorCensorBounded|TestR34V34NoCarryKeysCounted|TestR34V34PowGateOffByDefault|TestR34V34PowGateOn|TestR34V34WorkGuards|TestR34V34Random|TestR34V34UnchangedPaths|TestR34V34GasBudget|TestR34V34SimPreflight"
# r34 closure, gt_audit v3.4 audit round 1 (AUD1-01..09): fixes and stated-limit bounds (dvm/r34_gt_audit_v34_aud1_test.go)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34CAuditR1SetWorkBound|TestR34CAuditR1GateWindowSkew|TestR34CAuditR1WrongSponsorHonestLoss|TestR34CAuditR1AnswerBoundToDeployment|TestR34CAuditR1WorkMaxTxGas|TestR34CAuditR1CreditsFollowTag|TestR34CAuditR1MiniblockVersion|TestR34CAuditR1OwnerTransfer|TestR34CAuditR1StrayAsset"
# r34 closure, gt_audit v3.4 audit round 2 (AUD2-01..05): fixes and the AUD2-03 bound (dvm/r34_gt_audit_v34_aud2_test.go)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34CAuditR2OwnerEntrantSameRound|TestR34CAuditR2TagCollisionSharesCredits|TestR34CAuditR2ProofChainCost|TestR34CAuditR2WindowMinimums"
# r34 closure round 2, gt_audit v3.4 audit round 3 (AUD3-01..05): fixes and the AUD3-01 / AUD3-04 bounds (dvm/r34_gt_audit_v34_aud3_test.go)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34CAuditR3V33DigestUnlocksV34|TestR34CAuditR3TransferToSelf|TestR34CAuditR3AnonValueRefused|TestR34CAuditR3WindowLockBound"
# r34d independent audit R4D-01..05 of gt_audit v3.4: raw-digest guard shapes and copier bounds (dvm/r34_gt_audit_v34_aud4_test.go)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34DAuditR1V33AuditorAnsUnlocksV34|TestR34DAuditR1V33InFlightUnlocksV34|TestR34DAuditR1V33LateRevealNoStorage"
# r34d independent audit R2D-01..03 of gt_audit v3.4: sidecar Work figures checked, commit-window work and no-grace bounds (dvm/r34_gt_audit_v34_aud5_test.go)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34DAuditR2SidecarWorkFigures|TestR34DAuditR2GateCountsCommitWindowWork|TestR34DAuditR2LateProofBounded"
# r34e independent audit R3D-01..02 of gt_audit v3.4: ceil(b/nr) junk burn and the split-epoch pw reach, sidecar checked (dvm/r34_gt_audit_v34_aud6_test.go)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34DAuditR3JunkBurnIsCeil|TestR34DAuditR3PwMaxWithoutWholeEpoch"
# r34e independent audit R5D-01 of gt_audit v3.4: gt_cycle.py --audit-work-depth help figures checked against the measurement (dvm/r34_gt_audit_v34_aud7_test.go)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34EAuditR5CycleHelpWorkFigures|TestR34EAuditOverlapTransferConserve"
# r34e independent audit E2-01..02 of gt_audit v3.4: junk burn floor(b/nr) + (b mod nr), the maxtx chain cut and keeper bound (dvm/r34_gt_audit_v34_aud8_test.go)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34EAuditE2JunkBurnFloorPlusMod|TestR34EAuditE2OverMaxTxCutsChain"
# r34 GT-B47 / GT-B78 / GT-B86 (contracts/pool close): the gt_pool v4 revision PoCs + regressions and gt_beacon v3
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34PoolV4RA101ShiftedParse|TestR34PoolV4RA102StagedBigBlock|TestR34PoolV4RA103RolloverWindow|TestR34PoolV4RA104CopiedProofBound|TestR34PoolV4RA105SweepRecipient|TestR34PoolV4PA03LateRegisterBound|TestR34PoolV4MakeWholeEscrow|TestR34PoolV4EveryEntrypointTested|TestR34PoolV4NoDepositRefused|TestR34PoolV4RevisionDiffExact|TestR34PoolV4RevisionGas|TestR34BeaconV3RABCI1History|TestR34BeaconV3RABCI2Sweep|TestR34BeaconV3RABCI3Cancel|TestR34BeaconV3RABCL1Duplicate|TestR34BeaconV3Random|TestR34BeaconV3EveryEntrypointTested"
# r34c audit round 1 (contracts/pool): AP1-01..04 / AB1-01..02 regressions and bounds on gt_pool v4 and gt_beacon v3
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34PoolV4AP101WeightFixedAtBlock|TestR34PoolV4AP102CrossDeploymentBound|TestR34PoolV4AP103DropStage|TestR34PoolV4AP104SBound|TestR34PoolV4AP105CapNoWrap|TestR34BeaconV3AB101SubKeyScidBound|TestR34BeaconV3AB102FromRegressBound"
# R34c audit round 2 (contracts/pool): AP2-01 FIXED; AP2-02 / AP2-03 / AB2-01 ACCEPTED with bound tests (L10, L11, beacon)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34PoolV4AP201DelayedProofGraceBound|TestR34PoolV4AP202BoostRentalBound|TestR34PoolV4AP203EscrowHeldForTag|TestR34BeaconV3AB201SubKeyPseudonym"
# R34d closure round 2 (contracts/pool): AP3-01 FIXED (ProveS deletes in its join loop; L2 re-measured over every
# credit shape by AUD-P1 below); AP3-03 the snapshot-path hex worst case in TestR34PoolV4GasBudget (sidecar figures checked)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34PoolV4AP301StagedWorstCase"
# R34d closure round 2 fix 1 (contracts/pool), independent audit round 1 AUD-P1..P7: STAGE_PROVABLE_TX = the minimum over
# every credit shape (5,043, compute-bound), the every-shape hex maximum, the Late gas spread (dvm/r34d_pool_r1_test.go)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34dPoolR1StagedEveryShape|TestR34dPoolR1HexEveryShape|TestR34dPoolR1LateGasVaries"
# R34d closure round 2 fix 2 (contracts/pool), independent audit round 2: R2-A the staged race-loss bound (L4 restated),
# R2-B the 280-tx hex worst case with mainnet-sized and saturated stored values (dvm/r34d_pool_r2_test.go)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34dPoolR2StagedRaceLossBound|TestR34dPoolR2HexSaturatedValues"
# R34e closure round 3 (contracts/pool), independent audit round 3 R3-P1: the at-proof vectors pool_audit weighs a credit
# with (outsider double top-up, own Unlock + re-Lock, a same-block Lock on either side of the proof; dvm/r34e_pool_r3_test.go)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34ePoolR3AtProofVectors"
# R34e closure round 3 fix 1 (contracts/pool), independent audit round 1 R34e-A1..A4 on the pool tooling: a scoped
# history with an event-less tag, --tags subsets, an at_proof record without a tag, unanchored L8 blocks
# (dvm/r34e_audit_pool_r1_test.go; vectors harness/kat/data/r34e_pool_audit_r1.json)
NEW_TESTS['./dvm/'] = (f"{NEW_TESTS['./dvm/']}|TestR34eAuditPoolA1HistoryEmptyScopeTag|TestR34eAuditPoolA3AtProofMissingTag"
                       "|TestR34eAuditPoolA4L8PendingUnanchored|TestR34eAuditPoolR1Vectors")
# R34e closure round 3 fix 2 (contracts/pool), independent audit round 2 R2-F1: two blocks of one height (b<h> and
# tip<h+1> name different blocks); the audit PASSes in either topo order, prove_call sends each entry its own id
# (dvm/r34e_audit_pool_r2_test.go; vectors harness/kat/data/r34e_pool_audit_r2.json)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34eAuditR2F1TwoIdsAtOneHeight|TestR34eAuditPoolR2Vectors"
# R34f closure round 3 (contracts/pool), independent audit round 3 R3-F1..F4: a height another prover proved first is
# skipped (not an error), a failed walk still claims and audits, open claims are swept; --tags refuses labels; the B2
# gate refuses UNVERIFIED; storage-exact credits beat a stale at_proof record (dvm/r34f_audit_pool_r3_test.go)
NEW_TESTS['./dvm/'] = (f"{NEW_TESTS['./dvm/']}|TestR34fAuditR3F1RaceProvenSkipped|TestR34fAuditR3F2TagsRefused"
                       "|TestR34fAuditR3F3GateRefusesUnverified|TestR34fAuditR3F4StorageExactWins")
# R34f closure round 3 fix 1 (contracts/pool), independent audit R34f-P1-F1/F2: Claim / Late keep an inclusion margin
# before their deadline; a proof copy that reverted after another prover's proof is not recorded as ours
# (dvm/r34f_audit_pool_p1_test.go; F3/F4 in KAT harness/kat/test_gt_pool_r34f_p1.py)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34fAuditP1F1DeadlineMargin|TestR34fAuditP1F2RevertedCopy"
# R34f closure round 3 fix 2 (contracts/pool), independent audit R34f-P2-F1: a proof stored in a LATER block after our
# call reverted is not recorded as ours (dvm/r34f_audit_pool_p2_test.go; KAT harness/kat/test_gt_pool_r34f_p1.py Q2 'later')
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34fAuditP2F1LaterProof"
# R34h closure round 3 (contracts/pool), independent audit R34g-A3-F1: the rollover make-whole (the boost also shrinks
# the leftover Rollover spreads into e + 6 .. e + 13) restores every later pot (dvm/r34g_audit_pool_r3_test.go; KAT
# harness/kat/test_gt_pool_r34h.py Y1..Y3)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34gAuditPoolR3RolloverMadeWhole"
# R34h closure round 3 fix 1 (contracts/pool), independent audit R34h-A1-F3: a rollover make-whole pass after the
# Fund(e + 6) window still reaches pots e + 7 .. e + 13 with Fund(e + 7) and names pot e + 6 unreachable
# (dvm/r34h_audit_pool_r1_test.go; KAT harness/kat/test_gt_pool_r34h_a1.py B1..B5 cover R34h-A1-F1..F5)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34hAuditPoolR1LateFundReachesOpenPots"
# R34h closure round 3 fix 2 (contracts/pool), independent audit R34h-A2-F1/F2: the Rollover height the make-whole
# targets by is the block that first stored Fo<e> (chain, not a run-state note); a reverted Rollover of ours is never
# noted (dvm/r34h_audit_pool_r2_test.go; KAT harness/kat/test_gt_pool_r34h_a2.py C1..C3)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34hAuditPoolR2RolloverHeightFromChain"
# R34i closure round 3 (contracts/pool), independent audit R34h-A3-F1/F3: a rolled claim-less boosted epoch reads
# P0 = Fo<e> and owes nothing; the make-whole Fund's pot-s excess is <= M - 1 with allowance rise <= 4 (stated limit
# L15) (dvm/r34i_pool_r3_test.go; KAT harness/kat/test_gt_pool_r34h_a3.py D1..D3, D2 covers R34h-A3-F2)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34iPoolR3RolledClaimlessEpoch|TestR34iPoolR3FundOverfillBound"
# R34i closure round 3 fix 1 (contracts/pool), independent audit R34i-A1-F1: gt_pool_close.open_duties lists every
# open-proof-window epoch holding an unproven block of ours a later proof would credit boosted (pool_v4.boost_unproven)
# (dvm/r34i_pool_a1_test.go; KAT harness/kat/test_gt_pool_r34i_a1.py E1..E4)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34iPoolA1CloseListsUnprovenBoost"
# R34i closure round 3 fix 2 (contracts/pool), independent audit R34i-PA-F1 (info): sidecar row L6 states the
# pre-AP2-01 delayed-registration exposure as L + grace - 1 = 499 blocks, measured on the contract
# (dvm/r34i_pool_pa_test.go)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34iPoolPAF1DelayedRegistrationWindow"
OWNED += [f for f in sorted(__import__('glob').glob('dvm/r34i_*_test.go')) if f not in OWNED]
OWNED += [f for f in sorted(__import__('glob').glob('dvm/r34h_*_test.go')) if f not in OWNED]
OWNED += [f for f in sorted(__import__('glob').glob('dvm/r34g_*_test.go')) if f not in OWNED]
OWNED += [f for f in sorted(__import__('glob').glob('dvm/r34e_*_test.go')) if f not in OWNED]
OWNED += [f for f in sorted(__import__('glob').glob('dvm/r34f_*_test.go')) if f not in OWNED]
OWNED += [f for f in sorted(__import__('glob').glob('dvm/r34d_*_test.go')) if f not in OWNED]
OWNED += [f for f in sorted(__import__('glob').glob('dvm/r34_*_test.go')) + ['testnet/isolate.go', 'testnet/isolate_test.go',
          'testnet/gt-testnet/main.go', 'testnet/gt-testnet/main_test.go'] if f not in OWNED and not f.startswith('dvm/r34r3_')]
# r34r3 port: the round-3 contract fix and re-audit test files (gt_audit v3.3, gt_attest D-GT-41) are merged now
OWNED += [f for f in sorted(__import__('glob').glob('dvm/r34r3_*_test.go')) if f not in OWNED]
# r34 closure GT-B48/B49 (prize v3.2, service v3.1: gametheory/contracts/r34/; PoCs on the live sources, regressions on
# the new versions, random models, gas, the DVM sim pre-flights)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34cPrizeV31MinmatZeroStaleBoostPoC|TestR34cPrizeV32MinmatBounded|TestR34cPrizeV31CapNetZeroPoC|TestR34cPrizeV32CapStrict|TestR34cPrizeV31DrawCallerFirstPoC|TestR34cPrizeV32EnterDelay|TestR34cPrizeV32StatedCensorWhaleBound|TestR34cPrizeLongSaltBounded|TestR34cPrizeV31SponsorFundStrandedPoC|TestR34cPrizeV32RefundFund|TestR34cPrizeV31MatBeforeSetMATPoC|TestR34cPrizeV32MatBeforeSetMATSweep|TestR34cPrizeV32Invariants|TestR34cPrizeV32Gas|TestR34cPrizeV32SimPreflight|TestR34cSvcV3TieByRevealOrderPoC|TestR34cSvcV31TieContested|TestR34cSvcV3LastBlockSubsidyPoC|TestR34cSvcV31SubsidyNeedsMinW|TestR34cSvcV3SweepAssetNomatPoC|TestR34cSvcV3SetMATZeroPoC|TestR34cSvcV3AssetBeforeSetMATPoC|TestR34cSvcV31AssetGuards|TestR34cSvcV31AnonSponsorBounded|TestR34cSvcV31Random|TestR34cSvcV31Gas|TestR34cSvcV31SimPreflight"
OWNED += [f for f in sorted(__import__('glob').glob('dvm/r34c_*_test.go')) if f not in OWNED]
# r34 closure: independent audit round 1 of prize v3.2 / service v3.1 (AUD1-S1..S4, AUD1-P1..P3), regressions and bounds
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34cAud1SvcOwnerCaptureBounded|TestR34cAud1SvcSettleBySweep|TestR34cAud1SvcMinWFeeBound|TestR34cAud1SvcUpperHexRefused|TestR34cAud1SvcTipOverMinWBounded|TestR34cAud1PrizeFundNeedsFreeze|TestR34cAud1PrizeReuseSteerBounded|TestR34cAud1PrizeFundTimingBounded"
# R34 closure independent audit round 2 (AUD2-S1/S3/P2 regressions; AUD2-P1 is KAT Q15): dvm/r34c_audit_prizesvc_r2_test.go
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34cAud2SvcDustSponsorBounded|TestR34cAud2SvcDustRollBounded|TestR34cAud2SvcOwnerCaptureSmallS|TestR34cAud2SvcUnboostedCommitNoLock|TestR34cAud2PrizeLockBounded"
# R34 closure round 2 (r34d): independent audit round 3 (AUD3-S1 rho-priced Freeze, AUD3-S2 no StakeMAT lock; AUD3-C1
# is KAT IG5 + Q16): dvm/r34d_audit_prizesvc_r3_test.go
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34dAud3SvcRhoPricedCapture|TestR34dAud3SvcStakeNoLockWithoutCommit|TestR34dAud3PrizeStakeNoLockWithoutEnter"
# R34 closure round 2 (r34d): independent audit round 4 (AUD4-P1 no lock unboosted, AUD4-P2 revealw >= 11, AUD4-S1
# sidecar invariant, ACCEPTED AUD4-S2 bound; client parts are KAT Q17): dvm/r34d_audit_prizesvc_r4_test.go
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34dAud4PrizeUnboostedEnterNoLock|TestR34dAud4PrizeRevealwFloor|TestR34dAud4SvcSidecarInvariant|TestR34dAud4SvcCrossDeploymentBounded"
# R34 closure round 2 (r34d): independent audit round 5 (AUD5-S1 own rebate part + subsidy-only boost, AUD5-P1 worst-case
# Draw gas; static parts are KAT Q18): dvm/r34d_audit_prizesvc_r5_test.go
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34dAud5SvcOwnerBoostWashBounded|TestR34dAud5SvcSubsidyStillBoosted|TestR34dAud5PrizeDrawWorstGas"
OWNED += [f for f in sorted(__import__('glob').glob('dvm/r34d_*_test.go')) if f not in OWNED]
# R34 closure round 3 (r34e): independent audit round 6 (AUD6-S1 a subsidised epoch burns all of T<e>, Sponsor >= one
# fee; ACCEPTED one-fee grief bound; static parts are KAT Q19): dvm/r34e_audit_prizesvc_r6_test.go
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34eAud6SvcOwnerSubsidisedWashBounded|TestR34eAud6SvcSponsorFloorGriefBounded"
OWNED += [f for f in sorted(__import__('glob').glob('dvm/r34e_*_test.go')) if f not in OWNED]
VET_PKGS += [p for p in ('./testnet/', './testnet/gt-testnet/') if p not in VET_PKGS]
# r34c gorpc closure (child rft GT-B46, GT-B53..B56): the DVM-S1 estimate screen + deadline + replay budget, the remote
# answer-size charge (INF-G4), the state-read counter (INF-G6), the per-SCID tracker off switch and junk fill, the
# testnet NTP switch, the wallet duplicate-burn refusal (I12), and the GT-B56 robust-test upgrades (same test names)
for _pkg, _pat in {
        './cmd/derod/rpc/': 'TestR34DVMS1HazardScreen|TestR34GasEstimateDVMS1Refused|TestR34GasEstimateDeadlineRealHang'
                            '|TestR34EstimateBoundedRunner|TestR34DVMS1InstalledScreen|TestR34EstimateReplayBudget'
                            '|TestR34cResponseCostCharged|TestR34cRemoteLargeAnswerPaysBytes|TestR34cStateReadFailedCounted',
        './glue/dvmobs/': 'TestR34cSCIDDisabledCountsNothing|TestR34cSCIDTrackedGaugeFollowsConfig|TestR34cSCIDAutoSlotsJunkFill',
        './p2p/': 'TestR34cNTPDisableOnlyOffMainnet',
        './walletapi/': 'TestR34cBurnsDistinct',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
OWNED += [f for f in ('cmd/derod/rpc/r34_estimate_guard.go', 'cmd/derod/rpc/r34_estimate_guard_test.go',
                      'cmd/derod/rpc/r34c_response_cost.go', 'cmd/derod/rpc/r34c_response_cost_test.go',
                      'glue/dvmobs/scid_r34.go', 'glue/dvmobs/r34c_scid_test.go', 'p2p/timecheck.go',
                      'p2p/r34c_ntp_disable_test.go', 'walletapi/r34_wallet_guards.go', 'walletapi/r34_wallet_guards_test.go')
          if f not in OWNED]

UPSTREAM_BASE = 'bf274e5'           # pristine Release153 content (harness/baseline); rule #28 compares against it
NEW_TESTS_BASE = 'HEAD'
# r31 Part B dimension 4 (observability; rft §7 B285): Add_TX_To_Pool refusals counted by reason at the admission wrapper
NEW_TESTS['./glue/txpolicy/'] = (f"{NEW_TESTS['./glue/txpolicy/']}|" if './glue/txpolicy/' in NEW_TESTS else '') + \
    'TestR31PoolRefusalReasonsCoverAddTXToPool|TestR31PoolRefusedCountedByReason'
OWNED += [f for f in ('glue/txpolicy/txpolicy.go', 'glue/txpolicy/pool_refused_r31.go', 'glue/txpolicy/r31_pool_refused_test.go')
          if f not in OWNED]
VET_PKGS += [] if './glue/txpolicy/' in VET_PKGS else ['./glue/txpolicy/']
# R34 close (2026-11-22, child rft D-GT-73): the error-paths detector's discarded errors in game-theory code, fixed
NEW_TESTS['./walletapi/rpcserver/'] = f"{NEW_TESTS['./walletapi/rpcserver/']}|TestR34gOptionsUnencodableRequestRefused"
NEW_TESTS['./cmd/gt-wallet/'] = f"{NEW_TESTS['./cmd/gt-wallet/']}|TestR34gDaemonCallUnencodableParams"
OWNED += [f for f in ('walletapi/rpcserver/r34g_options_err_test.go',) if f not in OWNED]
# R34 D-GT-75 W3 (GT-B59 install headroom, GT-B58 census, GT-B54 xswd race-free / hermetic)
NEW_TESTS['./dvm/'] = f"{NEW_TESTS['./dvm/']}|TestR34hInstallHeadroomLive|TestR34hInstallHeadroomRulePlanted"
OWNED += [f for f in ('dvm/r34_gas_census_v3_test.go', 'dvm/r34_install_cap_test.go', 'walletapi/xswd/xswd.go',
                      'walletapi/xswd/methods.go', 'walletapi/xswd/xswd_test.go', 'walletapi/xswd/r34h_fakedaemon_test.go')
          if f not in OWNED]
VET_PKGS += [] if './walletapi/xswd/' in VET_PKGS else ['./walletapi/xswd/']
# R35 B377 (cr-tools-mirror FX-01/FX-05/FX-06/FX-10): the shared store guard of the graviton-opening tools
# (tools/internal/storeguard), emission-audit's exit rules and -state guard, extract's openCopy, launchd-derod's multiset
# flag parity; none is env-gated (forged probes, forged summaries, temp dirs)
for _pkg, _pat in {
    './tools/internal/storeguard/': 'TestR35StoreguardNode2PathRefused|TestR35StoreguardRunningDerodDataDir'
                                    '|TestR35StoreguardEnvListSymlinkAndConfirmation|TestR35StoreguardParsePS|TestR35StoreguardGuardConfirmation'
                                    '|TestR35StoreguardGoTestBinaryIsNotANode',
    './tools/emission-audit/': 'TestR35ArchiveExitRules|TestR35RangeExitRules|TestR35OpenStateRefusesLiveStores|TestR35WriteJSONReportsErrors',
    './tools/forensics/': 'TestR35ExtractOpenCopyGuard|TestR35ExtractInitRefusesLiveConfirmation',
    './tools/forensics/a2/': 'TestR35A2ConfirmationGuard|TestR35A2InitRefusesLiveConfirmation',
    './tools/launchd-derod/': 'TestR35FlagParityRepeatedFlags',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
OWNED += [f for f in ('tools/internal/storeguard/storeguard.go', 'tools/internal/storeguard/r35_storeguard_test.go',
                      'tools/emission-audit/r35_exit_guard_test.go', 'tools/forensics/r35_opencopy_test.go',
                      'tools/forensics/r35_storeguard.go', 'tools/forensics/a2/r35_storeguard.go', 'tools/forensics/a2/r35_storeguard_test.go',
                      'tools/launchd-derod/r35_flag_multiset_test.go') if f not in OWNED]

# R35 B368 (P2P-06, wave 2 twonode2): the periodic peers / bans / v2_offences / first_relay save runs in every dial mode
# (persist_loop started from P2P_Init; node 2's --add-exclusive-node never ran the old ticker)
NEW_TESTS['./p2p/'] = (f"{NEW_TESTS['./p2p/']}|" if './p2p/' in NEW_TESTS else '') + 'TestR35PersistLoopFires|TestR35PersistStartedInEveryDialMode'
OWNED += [f for f in ('p2p/r35_persist_test.go',) if f not in OWNED]

# R35 run-7 S4: the two remote built-in layers (ws_hardening any_reserved with the guard off; remote_bridge
# DisableBuiltin) masked each other end to end, so gm-r23bsec-http-reserved-guardoff was MISSED; each pinned alone
NEW_TESTS['./cmd/derod/rpc/'] = (f"{NEW_TESTS['./cmd/derod/rpc/']}|" if './cmd/derod/rpc/' in NEW_TESTS else '') \
    + 'TestR35RemoteBridgeHasNoBuiltins|TestR35GuardOffReservedRefusedBeforeBridge'
OWNED += [f for f in ('cmd/derod/rpc/r35_guardoff_layers_test.go',) if f not in OWNED]

# R35 GT-B151 / GT-B154 (wave 1 gttruth): the sc_lint parser view and the DVM footgun pins, gt-wallet unknown balance
for _pkg, _pat in {
    './cmd/gt-sclint/': 'TestR35SclintParserView',
    './cmd/gt-wallet/': 'TestR35GTWalletBalanceUnknownIsNotZero',
    './dvm/': 'TestR35RemTokenTruncatesLine|TestR35SubstrWrapPanics|TestR35UnaryMinusPanics|TestR35UnaryNotIsBitwise',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
VET_PKGS += [] if './cmd/gt-sclint/' in VET_PKGS else ['./cmd/gt-sclint/']
# R35 B152 (wave 2): the sync families visible at 0 before the first resync (p2p/sync_preregister_r35.go)
NEW_TESTS['./p2p/'] = f"{NEW_TESTS['./p2p/']}|TestR35UnlabelledP2PFamiliesVisibleAtZero"
OWNED += [f for f in ('p2p/sync_preregister_r35.go', 'p2p/sync_preregister_r35_test.go') if f not in OWNED]
OWNED += [f for f in ('p2p/heavy_preregister_r35.go',) if f not in OWNED]   # R35 run 4: p2p_heavy_refusals_total at 0

# R35 B346-B349 / GT-B149 / GT-B150 (wave 2 dvmcensus, O-DVM-RB): the DVM resource-bound screen (glue/dvmscreen) and
# its mempool wiring (txcanon.Admit, derod attach), GetGasEstimate bounds, the clone census tool and the graviton key
# pin, the child-process DVM fuzzer. Opt-in (NOT registered): dvm TestR35ResourceFuzzChild (runs only as the
# fuzzer's child) and blockchain TestR35RollingReplay (needs DERO_R35_REPLAY_DATADIR on a clone).
for _pkg, _pat in {
    './glue/dvmscreen/': 'TestR35DvmscreenClasses|TestR35DvmscreenMempoolPolicy|TestR35DvmscreenCostBound|TestR35DvmscreenCallEntrypoint',
    './glue/txcanon/': 'TestR35AdmitRunsDvmscreen',
    './cmd/derod/': 'TestR35DvmscreenInstalledCode',
    './cmd/derod/rpc/': 'TestR35EstimateHexChainRefused|TestR35EstimateInputBounds|TestR35EstimateActiveReservation',
    './tools/forensics/dvmcensus/': 'TestR35DvmCensus|TestR35GravitonLongKeyReload',
    './dvm/': 'TestR35ResourceFuzz',
    './blockchain/': 'TestR35RollingReplayGuard',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
OWNED += [f for f in ('glue/dvmscreen/dvmscreen.go', 'glue/dvmscreen/r35_dvmscreen_test.go', 'glue/txcanon/r35_dvmscreen_wired_test.go',
                      'cmd/derod/dvmscreen_r35.go', 'cmd/derod/r35_dvmscreen_test.go', 'cmd/derod/rpc/r35_estimate_bounds_test.go',
                      'tools/forensics/dvmcensus/main.go', 'tools/forensics/dvmcensus/r35_dvmcensus_test.go',
                      'tools/forensics/dvmcensus/r35_graviton_key_test.go', 'dvm/r35_resource_fuzz_test.go',
                      'blockchain/r35_rolling_replay_test.go') if f not in OWNED]
VET_PKGS += [p for p in ('./glue/dvmscreen/', './tools/forensics/dvmcensus/') if p not in VET_PKGS]

# R35 wave 2 (2026-11-25, 15 merged workstreams: disclosure, observatory, emission, dvmcensus, rpc, wallet, p2p, lifecycle,
# storage, testnet, crashsafe, economics, assurance, twonode2, fixups) and the merge residuals: every new TestR35* the NT1
# census found unregistered, and the new Go files this fork owns (gofmt)
for _pkg, _pat in {
    './astrobwt/astrobwtv3/': 'TestR35AstroBWTv3BigEndianStride',
    './blockchain/': 'TestR35ProofBoundCoversCalcSupplyLimit|TestR35RegistrationLagPin|TestR35RewindAtFloorIsNoop|TestR35RewindAtPruneFloorIsNoop|TestR35SimVsChainTXIDBranch|TestR35TemplateRegistrationsCapped|TestR35TopoWriteFailureRefused|TestR35TornTxReincludeRejected|TestR35UserKeyAssetKeyNamespace',
        './cmd/dero-wallet-cli/': 'TestR35EnvSecretsPrecedence|TestR35SignalSavesAndClosesWallet|TestR35VerifyPaymentProofCommand',
    './cmd/derod/': 'TestR35BinarySIGHUPOrderedShutdown|TestR35BinaryStartupFailuresExitNonZero|TestR35CheckBindFlags|TestR35ConsensusEnvRefusalPerNetwork|TestR35ConsoleFilesUnderDatadir|TestR35CtrlCRequestsExit|TestR35DerodExitSignalsSIGHUP|TestR35EndianRefusal|TestR35EndianRefusalFirstInMain|TestR35PopRequest|TestR35StartupFailuresExitNonZero',
    './cmd/derod/rpc/': 'TestR35BindAddressesFailClosed|TestR35DebitFloorAndCountOnce|TestR35EstimateNonlocalBusy|TestR35EstimateRunawayCapAtomic|TestR35ForeignAnswerBytesDebited|TestR35GetSCCursorCacheSameAnswer|TestR35GetSCScanCharged|TestR35GetworkDefaultBindLoopbackOffMainnet|TestR35OneWeightTable|TestR35OverBucketDebit|TestR35PowRecoveredPanicsExported|TestR35RemoteErrorSanitized|TestR35RemoteLargeAnswerDebited|TestR35RemoteWSObserved|TestR35SanitizeRemoteText|TestR35SendRawStackCut|TestR35SumRecoveredEveryLevel|TestR35SyncInfoCallerClass',
    './cmd/explorer/explorerlib/': 'TestR35ExplorerListenFailsClosed|TestR35ProofDisclaimerRenders|TestR35ProveBounded',
    './cmd/simulator/': 'TestR35TemplateFailuresBackoff',
    './dvm/': 'TestR35AttestV4Exhaustive|TestR35AttestV4Random|TestR35AuditV34RA101ShiftedParse|TestR35PoolV5FineWeights|TestR35PoolV5InstallAndBounds|TestR35PoolV5SoloWalkAndCap|TestR35PoolV5Sunset|TestR35PoolV5TwoMembersCap|TestR35PoolV5WmaxAndPcap',
    './globals/': 'TestR35CronRecoverCountsAndLogs',
    './glue/emission/': 'TestR35AuditInstallCreditOverDepositAlerts|TestR35AuditInstallFailDepositDestroyed|TestR35AuditInstallFailRefundWouldShowAsPayout|TestR35AuditPayeeWithSCPayoutExplained|TestR35SplitPayoutSolves',
    './glue/txcanon/': 'TestR35ObserveRegistrationClasses',
    './metrics/': 'TestR35DumpPostCountsHTTPErrors|TestR35FreeDiskAbsentOnStatfsError',
    './p2p/': 'TestR35BanTruthTable|TestR35CblockFromReply|TestR35ChunkSlotsRace|TestR35DuplicatePeerIDKeepsOlder|TestR35GetObjectReplyBudget|TestR35GossipBatchCaps|TestR35HeavyNetgroupCapAndReserve|TestR35InboundNetgroupCapAtAdd|TestR35LightHandlerCap|TestR35NeverBanNoDNSUnderLocks|TestR35NonbanlistBuiltBeforeGoroutines|TestR35PeerListThrottled|TestR35SelfIDHandshakeReplyRefused|TestR35SyncRewindBranchUnreachable|TestR35UnbanTruth|TestR35UniqueConnectionsKeepsOldest|TestR35UnrequestedChunkDropped',
    './testnet/': 'TestR35ForbiddenDirNode2Store|TestR35PlanStarDistinctRemoteIPs|TestR35ReservedCoversHostServices',
    './testnet/gt-testnet/': 'TestR35DifficultyEnvSameOnEveryNode|TestR35NodeStopStart|TestR35Producer|TestR35UpNotReadyStopsNodes|TestR35UpPartialFailureStopsStarted',
    './tools/storecheck/': 'TestR35StorecheckDefaultGuardRefusesNode2|TestR35StorecheckFullClean|TestR35StorecheckFullPlaceholders|TestR35StorecheckFullSideAndTornBlockFile|TestR35StorecheckFullStoreGuard|TestR35StorecheckFullTopoHole|TestR35StorecheckFullTopoOrderRules|TestR35StorecheckFullTornTxOutsideAnyBlock|TestR35StorecheckFullTxHashAndPlace|TestR35StorecheckProofCutTx|TestR35StorecheckTipSlackCloneRace',
    './transaction/': 'TestR35DeserializePanicPaths',
    './walletapi/': 'TestR35CallRawNilClientOffline|TestR35ConnectFailedDialStaysOffline|TestR35DecodeBoundCoversMaxSupply|TestR35FundsCheckedAtBuildTopo|TestR35LookupBounded|TestR35SendAcceptAndDropIsAmbiguous|TestR35TokenBalanceNotSupplyBound|TestR35TransferPayload0BuildTopoPin',
    './walletapi/rpcserver/': 'TestR35AmbiguousSendKeyedRetryOneTx|TestR35AmbiguousSendResolvedAtOnce|TestR35AmbiguousSendUnkeyedNoRebuild|TestR35BuildAndSendStopsOnAmbiguous|TestR35PaymentProofRPCOnASimulatorChain|TestR35ScInvokeLookupBeforeRing|TestR35VerifyPaymentProofRegistered',
    './walletapi/xswd/': 'TestR35ConnBoundAuthorization|TestR35DispatchRecoversPanic|TestR35DuplicateIDReachesNoHandler|TestR35EarlyRefusalSanitizesPermissions|TestR35ExtraMapPerRequest|TestR35ProxyReconnectFlood|TestR35StopClosesPendingPrompts|TestR35StopNoSessionLeak',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
OWNED += [f for f in (
    'astrobwt/astrobwtv3/r35_endian_branch_test.go',
    'blockchain/mempool/r35_housekeeping_race_test.go',
    'blockchain/r35_export_test.go',
    'blockchain/r35_sim_vs_chain_test.go',
    'blockchain/r35_storage_pins_test.go',
    'blockchain/r35_supply_bound_test.go',
    'blockchain/r35_topo_write_internal_test.go',
    'cmd/dero-wallet-cli/r35_secrets_signals.go',
    'cmd/dero-wallet-cli/r35_secrets_signals_test.go',
    'cmd/dero-wallet-cli/r35_verify_proof.go',
    'cmd/dero-wallet-cli/r35_verify_proof_test.go',
    'cmd/derod/endian_guard_r35.go',
    'cmd/derod/endian_guard_r35_test.go',
    'cmd/derod/lifecycle_r35.go',
    'cmd/derod/r35_binary_test.go',
    'cmd/derod/r35_lifecycle_test.go',
    'cmd/derod/rpc/r35_getsc_cursor.go',
    'cmd/derod/rpc/r35_observe.go',
    'cmd/derod/rpc/r35_observe_test.go',
    'cmd/derod/rpc/r35_rpc_cost.go',
    'cmd/derod/rpc/r35_rpc_privacy.go',
    'cmd/derod/rpc/r35_rpc_test.go',
    'cmd/explorer/explorerlib/r35_listen_test.go',
    'cmd/explorer/explorerlib/r35_proof_bounds.go',
    'cmd/explorer/explorerlib/r35_proof_bounds_test.go',
    'cmd/simulator/r35_template_backoff_test.go',
    'dvm/r35_contract_assurance_test.go',
    'dvm/r35_pool_v5_test.go',
    'globals/r35_cron_test.go',
    'glue/emission/r35_install_fail_test.go',
    'glue/txcanon/r35_observe_registration_test.go',
    'metrics/r35_observe_test.go',
    'p2p/never_ban_names_r35.go',
    'p2p/peer_identity_r35.go',
    'p2p/r35_p2p_identity_test.go',
    'tools/storecheck/r35_full_test.go',
    'tools/storecheck/r35_tipslack_test.go',
    'transaction/r35_deserialize_panics_test.go',
    'transaction/r35_gethash_bench_test.go',
    'walletapi/r35_balance_bound_test.go',
    'walletapi/r35_callraw_test.go',
    'walletapi/r35_daemon_client.go',
    'walletapi/r35_funds_check_test.go',
    'walletapi/r35_token_bound_test.go',
    'walletapi/rpcserver/r35_ambiguous_send_test.go',
    'walletapi/rpcserver/r35_payment_proof_sim_test.go',
    'walletapi/rpcserver/rpc_verify_payment_proof.go',
    'walletapi/xswd/r35_xswd_test.go',
) if f not in OWNED]

# R36 GT-B162: the gt_audit v3.4 behaviour suite on the v3.5 candidate (dvm/r36_audit_v35_suite_test.go; tests only, D-21)
for _pkg, _pat in {
    './dvm/': 'TestR36AuditV35CreditsAndVersion|TestR36AuditV35Defaults|TestR36AuditV35GasFigures|TestR36AuditV35HeaderAnchor|TestR36AuditV35OnlyAnchorDiffers|TestR36AuditV35PowGate|TestR36AuditV35Random|TestR36AuditV35SetWorkBoundWindow|TestR36AuditV35SquatAndEfee|TestR36AuditV35WorkGuards',
}.items():
    NEW_TESTS[_pkg] = f'{NEW_TESTS[_pkg]}|{_pat}' if _pkg in NEW_TESTS else _pat
OWNED += [f for f in ('dvm/r36_audit_v35_suite_test.go',) if f not in OWNED]

# R36 B396 / GT-B165 (D-56, D-GT-92): the mempool policy refuses an SC_INSTALL whose SCID starts with 0x3a (glue/dvmscreen
# ColonSCID; its contract tree can never be committed). Policy only, block validation unchanged (D-21).
NEW_TESTS['./glue/dvmscreen/'] = f"{NEW_TESTS['./glue/dvmscreen/']}|TestR36DvmscreenColonSCIDInstall"
OWNED += [f for f in ('glue/dvmscreen/r36_colon_scid_test.go',) if f not in OWNED]

# r23c: the round registry. Before r23c every round re-typed its ids into the run command (--new-tests-base) and into
# this file (ROUND_NEW_METHODS), and the next session had to dig them out of a transcript. harness/round.json now
# names them once; 'pending' means not known yet and is never used as a value. A missing or unreadable registry
# falls back to the pre-r23c literals, and the BEGIN event says which source each value came from.
ROUND_FILE = HARNESS / 'round.json'
PENDING = 'pending'


def load_round(path=None):
    """(registry, current round) from harness/round.json; ({}, {}) when it is missing or unreadable"""
    try:
        reg = json.loads(Path(path or ROUND_FILE).read_text())
    except (OSError, ValueError):
        return {}, {}
    cur = next((r for r in reg.get('rounds', []) if isinstance(r, dict) and r.get('id') == reg.get('current')), {})
    return reg, cur


def known(v):
    """a registry value that may be used: present and not the literal 'pending'"""
    return v not in (None, '', PENDING)


def resolve_new_tests_base(cli, cur):
    """(base, source) for S3a: --new-tests-base wins, then the current round's new_tests_base, then HEAD (pre-r23c)"""
    if cli:
        return cli, 'cli'
    if known((cur or {}).get('new_tests_base')):
        return cur['new_tests_base'], 'round.json'
    return 'HEAD', 'default'


ROUND_STATUSES = ('planned', 'in-progress', 'implemented', 'shipped', 'measured')   # r23c: implemented = merged, pipeline run, installed, not yet measured live
ROUND_DONE = ('implemented', 'shipped', 'measured')   # statuses that must name their version, merge and pipeline
ROUND_COMMIT_FIELDS = ('new_tests_base', 'merge_commit', 'head_after')
NO_DATA_BEFORE_RUN = ('merge_commit', 'head_after', 'pipeline_full', 'go_mutations', 'version_suffix')


# R35 B372 (HT-11): a done round's pipeline_full is judged by its run record, not only by being named. r34 cites
# pipeline_20261123T115502 (ok False: every stage PASS/PAUSED up to install, project FAIL) and its project-only
# pipeline_20261123T222248 (PASS); child rft D-GT-83 accepted that pair in prose. The rule as code:
#   * every stage before S7 is PASS / PAUSED / SKIP and the run reached install (no run that failed early certifies);
#   * S7 (project) PASSED in the full run, or exemption D-GT-83: pipeline_project names a project-only record (no
#     build stage) whose project stage PASSED;
#   * a named pipeline_project must itself be a project-only PASS.
# Rounds before FULL_RUN_RULE_FROM predate the rule: r28d and r29 closed on full runs whose project stage FAILED and
# named no project-only record (registry as of 84a3e323); they are listed, not re-judged.
FULL_RUN_RULE_FROM = 'r30'
FULL_RUN_EXEMPTIONS = {'D-GT-83': 'project FAIL in the full run, certified by a project-only PASS named in pipeline_project'}
PRE_S7_OK = ('PASS', 'PAUSED', 'SKIP')
POST_INSTALL = ('project', 'regen', 'done', 'run', 'round')


def run_stages(events):
    """{stage: its last terminal status} of one run record. Pure."""
    out = {}
    for o in events or ():
        if o.get('status') in ('PASS', 'FAIL', 'SKIP', 'REFUSED', 'PAUSED'):
            out[o.get('stage')] = o['status']
    return out


def full_run_problems(rid, r, read_run, current=False, warn=None):
    """[error] of one done round's pipeline_full / pipeline_project against their run records (HT-11 rule above).
    read_run(name) -> the record's events, or None when it is missing. Pure given read_run. R35 D-50: while `rid` is the
    CURRENT round, a project FAIL with no project-only PASS named yet is a warning (appended to `warn`), not an error:
    the certifying project-only run that supplies the PASS is itself refused at BEGIN otherwise, and its own S7 (KAT
    KH4) re-reads the committed registry. Once the registry's current moves on, it is an error again, so a closed round
    never stays uncertified. A NAMED pipeline_project is judged as before."""
    err = []
    full = read_run(str(r.get('pipeline_full')))
    if full is None:
        return [f"{rid}: pipeline_full {r.get('pipeline_full')} has no run record"]
    st = run_stages(full)
    bad = sorted(f'{k} {v}' for k, v in st.items() if k not in POST_INSTALL and v not in PRE_S7_OK)
    if bad:
        err.append(f"{rid}: pipeline_full {r.get('pipeline_full')} failed before S7: {bad}")
    if 'install' not in st:
        err.append(f"{rid}: pipeline_full {r.get('pipeline_full')} never reached install")
    proj = None
    if known(r.get('pipeline_project')):
        pev = read_run(str(r.get('pipeline_project')))
        pst = run_stages(pev)
        if pev is None:
            err.append(f"{rid}: pipeline_project {r.get('pipeline_project')} has no run record")
        elif 'build' in pst or pst.get('project') != 'PASS':
            err.append(f"{rid}: pipeline_project {r.get('pipeline_project')} is not a project-only PASS ({pst.get('project')})")
        else:
            proj = 'PASS'
    if st.get('project') != 'PASS' and proj != 'PASS':
        msg = (f"{rid}: pipeline_full {r.get('pipeline_full')} project {st.get('project')} and no project-only PASS "
               f"in pipeline_project (exemption D-GT-83 needs one)")
        if current and not known(r.get('pipeline_project')) and warn is not None:
            warn.append(msg + ': certify with a project-only run, then name it (D-50)')
        else:
            err.append(msg)
    return err


def read_run_record(name, root=None):
    """the events of harness/loop/runs/<name>.jsonl ('pipeline-<TS>' or 'pipeline_<TS>'), torn lines skipped; None when
    the record is missing. Reads one file."""
    p = Path(root or ROOT) / 'harness/loop/runs' / (str(name).replace('pipeline-', 'pipeline_', 1) + '.jsonl')
    try:
        text = p.read_text(errors='replace')
    except OSError:
        return None
    out = []
    for line in text.splitlines():
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if isinstance(o, dict):
            out.append(o)
    return out


def round_problems(reg, version_suffix, commit_ok, read_run=None):
    """(errors, warnings) of a registry. version_suffix: the +suffix config/version.go carries; commit_ok(rev) says a
    revision resolves. Pure, so the KAT can feed it forged registries. A planned round may hold no result (a number
    before the round ran is a guess); a shipped one must name its version, merge and pipeline; the current round's
    version must match config/version.go once it is set (an in-progress round may still carry the previous one)."""
    err, warn = [], []
    rounds = reg.get('rounds') if isinstance(reg, dict) else None
    if not isinstance(rounds, list) or not rounds:
        return ['no rounds list'], warn
    ids = [r.get('id') for r in rounds if isinstance(r, dict)]
    if len(ids) != len(rounds) or len(set(ids)) != len(ids):
        err.append(f'round ids missing or repeated: {ids}')
    if reg.get('current') not in ids:
        err.append(f"current {reg.get('current')!r} is not a listed round")
    if sum(1 for r in rounds if isinstance(r, dict) and r.get('status') == 'in-progress') > 1:
        err.append('more than one round in-progress')
    if reg.get('upstream_base') != UPSTREAM_BASE:
        err.append(f"upstream_base {reg.get('upstream_base')!r} != pipeline UPSTREAM_BASE {UPSTREAM_BASE!r}")
    ruled = set(ids[ids.index(FULL_RUN_RULE_FROM):] if FULL_RUN_RULE_FROM in ids else ids)   # R35 B372 (HT-11)
    for r in (x for x in rounds if isinstance(x, dict)):
        rid, st = r.get('id'), r.get('status')
        if st not in ROUND_STATUSES:
            err.append(f'{rid}: status {st!r} not in {ROUND_STATUSES}')
        gs = r.get('github_sync') or {}
        for f, v in [(f, r.get(f)) for f in ROUND_COMMIT_FIELDS] + [('github_sync.' + k, gs.get(k)) for k in ('base', 'target')]:
            if v is None:
                err.append(f'{rid}: {f} absent (write "pending" when it is not known)')
            elif known(v) and not commit_ok(v):
                err.append(f'{rid}: {f} {v!r} does not resolve to a commit')
        if st == 'planned':
            err += [f'{rid}: planned round carries a result {f}={r.get(f)!r}' for f in NO_DATA_BEFORE_RUN if known(r.get(f))]
        if st in ROUND_DONE:
            err += [f'{rid}: {st} round lacks {f}' for f in ('version_suffix', 'merge_commit', 'pipeline_full') if not known(r.get(f))]
            if read_run is not None and known(r.get('pipeline_full')) and rid in ruled:
                err += full_run_problems(rid, r, read_run, current=(rid == reg.get('current')), warn=warn)   # R35 B372 (HT-11), D-50
        gm = r.get('go_mutations')
        if known(gm) and not re.fullmatch(r'\d+/\d+', str(gm)):
            err.append(f'{rid}: go_mutations {gm!r} is not caught/total')
        nm = r.get('new_rpc_methods', {})
        if not isinstance(nm, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in nm.items()):
            err.append(f'{rid}: new_rpc_methods must map method -> probe key')
    err += track_problems(reg)                           # r24: tracks.{miner,node} = active|paused
    cur = next((r for r in rounds if isinstance(r, dict) and r.get('id') == reg.get('current')), None)
    if cur and version_suffix is not None:
        want = cur.get('version_suffix')
        shipped = {r.get('version_suffix') for r in rounds if isinstance(r, dict) and r.get('status') in ROUND_DONE}
        if cur.get('status') in ROUND_DONE and want != version_suffix:
            err.append(f"current {cur.get('id')} is {cur.get('status')} as {want!r} but config/version.go says {version_suffix!r}")
        elif known(want) and want != version_suffix:
            warn.append(f"current {cur.get('id')} names {want!r}; config/version.go still says {version_suffix!r}")
        elif not known(want) and version_suffix not in shipped:
            warn.append(f"config/version.go says {version_suffix!r}: set rounds[{cur.get('id')}].version_suffix")
    return err, warn


def track_problems(reg):
    """r24: the registry's tracks errors (kit/roundtracks.track_problems). Without the kit module (a KAT copy) a round
    that names tracks is an error: an unvalidated pause must not pass."""
    rt = _roundtracks()
    if rt:
        return rt.track_problems(reg)
    return [f"{r.get('id')}: tracks present but kit/roundtracks.py is missing" for r in (reg.get('rounds') or [])
            if isinstance(r, dict) and 'tracks' in r]


def version_suffix_of(text):
    """the +suffix of config/version.go's MustParse literal (e.g. 22102026.r23b), or None"""
    m = re.search(r'MustParse\("[^"+]*\+([^"]+)"\)', text or '')
    return m.group(1) if m else None


ROUND_REG, CUR_ROUND = load_round()
FLAKY_COUNT = 3
# R34 close (2026-11-22, pipeline_20261122T093743): S3a ran a package's new tests in ONE go test call; ./dvm's 348 R34
# tests x 3 under -race need about 2,600 s (TestR34dPoolR1StagedEveryShape 191 s, TestR34PoolV4AP301StagedWorstCase 173 s
# and TestR34DiffCorpus 114 s per run) and hit go test's -timeout (29 m: 'panic: test timed out', 822 of 1,044 runs
# passed, none failed) -> broken ['<package>']. Each call now gets at most FLAKY_CHUNK tests, each call its own budget.
FLAKY_CHUNK = 40


def chunks(names, n=None):
    """[[name]] of at most n names each, order kept, every name exactly once. Pure."""
    n = max(1, int(n or FLAKY_CHUNK))
    names = list(names)
    return [names[i:i + n] for i in range(0, len(names), n)]


def measured_row_problems(reg, root=None):
    """r34 (the user: "nothing is left open or partial"; harness/kit/roundrows.py): when the registry marks the current
    round measured, every child-rft §7 row is DONE / CLOSED / STANDING / NO-GO (FIXED) or carried by a D-GT decision that
    names it and the round it moves to; otherwise the violations (one per row). [] when the round is not measured, or
    the tree has no kit/roundrows.py or no child rft (a KAT copy).
    r35 (rft §7 B374, HK-11): BOTH rfts (child §7 / §0.4 and parent dero-rft §7 / §0.12), a carry needs the explicit
    '<id> -> R<n>' token, a malformed row and a row of no area (harness/areas.json) are violations too; an rft the tree
    does not hold is not judged."""
    root = Path(root or ROOT)
    tool = HARNESS / 'kit/roundrows.py'
    if not tool.is_file():
        return []
    spec = importlib.util.spec_from_file_location(f'roundrows_for_pipeline_{id(HARNESS)}', tool)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return [v for _name, _applied, viol, _j in m.problems_all(root, reg) for v in viol]


def _roundtracks():
    """r24: kit/roundtracks.py (shared with run_gates), or None when a copy of this file has no kit/ next to it (a KAT
    copy): then no track is ever paused, which is the pre-r24 behaviour, never a weaker one"""
    try:
        spec = importlib.util.spec_from_file_location(f'roundtracks_for_pipeline_{id(HARNESS)}', HARNESS / 'kit/roundtracks.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    except (OSError, ImportError, SyntaxError):
        return None


RT = _roundtracks()
MINER_TRACK = RT.track_state(ROUND_REG) if RT else ('active', 'kit/roundtracks.py not found: the track runs')


def _stepbudget():
    """r28 (B133): kit/stepbudget.py, or None in a copy without kit/ (then no budget is reported, nothing fails)"""
    try:
        spec = importlib.util.spec_from_file_location(f'stepbudget_for_pipeline_{id(HARNESS)}', HARNESS / 'kit/stepbudget.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    except (OSError, ImportError, SyntaxError):
        return None


def _tooling_kpis():
    """R35 B372 (HT-05): intel/tooling_intel.py, the one definition of the KAT-file and KAT-mutation counts
    (kat_file_steps, kat_mutations, kat_coupled), or None in a copy without it (the fields then read 'pending')."""
    try:
        spec = importlib.util.spec_from_file_location(f'tooling_for_pipeline_{id(HARNESS)}', HARNESS / 'intel/tooling_intel.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    except (OSError, ImportError, SyntaxError):
        return None


def kat_file_fields(events, tree_kats, T):
    """R35 B372 (HT-05): the project event's KAT-file fields. 'kats 35/35' was verify_deroarch's own DK suite
    (KAT_LAST.json) shown as the KAT stage while 235 KAT files ran. Returns {'kat_files': 'passed/run',
    'kat_mutations': 'proved/total (coupled n)', 'kat_files_missing': [tree KAT files this S7 neither ran nor
    skipped]}; T = tooling_intel (None: 'pending'). Pure."""
    if T is None:
        return {'kat_files': PENDING, 'kat_mutations': PENDING, 'kat_files_missing': []}
    pr = T.kat_file_steps(events) or (0, 0)
    seen = {Path(str(o.get('step') or o.get('failed_step') or '')).name for o in events if o.get('stage') == 'project'}
    lines = [l for o in events if o.get('stage') == 'project' and str(o.get('step', '')).startswith('harness/kat/')
             for l in (o.get('last') or [])]
    mp, mt = T.kat_mutations(lines)
    c = T.kat_coupled(lines)
    return {'kat_files': f'{pr[0]}/{pr[1]}', 'kat_mutations': f"{mp}/{mt} (coupled {PENDING if c is None else c})",
            'kat_files_missing': sorted(n for n in tree_kats if n not in seen)}


def budget_report(events, root=None):
    """r28 (B133): the project event's `over_budget` field from this run's events (report-only), or a reason string
    when the budget file or the kit is missing. Never raises."""
    sb = _stepbudget()
    if sb is None:
        return 'pending (kit/stepbudget.py not found)'
    try:
        return sb.report(events, sb.load(root or ROOT))
    except (OSError, ValueError) as e:
        return f'pending (harness/loop/STEP_BUDGETS.json unreadable: {type(e).__name__})'


def miner_sources_changed(base):
    """r24: the changed paths under the miner sources since `base` (tracked diff + untracked files), or None when git
    cannot say (then a paused S4b/S4c runs anyway). r25 (B49): plus the changed non-test sources of every first-party
    package the miner binary is built from (`go list -deps ./cmd/dero-miner`, kit/roundtracks.miner_relevant); a
    version-string-only config/version.go is exempt. go list failing = None (the stage runs)."""
    paths = list(RT.MINER_PATHS) if RT else ['cmd/dero-miner', 'astrobwt', 'gpu-miner-poc']
    if RT and hasattr(RT, 'miner_relevant'):
        rcd, deps_out, _ = sh(list(RT.MINER_DEPS_CMD), timeout=300)
        rc, out, _ = sh(['git', 'diff', '--name-only', base], timeout=120)
        rc2, out2, _ = sh(['git', 'ls-files', '--others', '--exclude-standard'], timeout=120)
        if rcd != 0 or rc != 0 or rc2 != 0:
            return None
        rcv, vdiff, _ = sh(['git', 'diff', '-U0', base, '--', RT.VERSION_FILE], timeout=120)
        return RT.miner_relevant(sorted(set(out.split()) | set(out2.split())), RT.miner_dep_dirs(deps_out, ROOT),
                                 rcv == 0 and RT.version_only(vdiff))
    rc, out, _ = sh(['git', 'diff', '--name-only', base, '--', *paths], timeout=120)
    rc2, out2, _ = sh(['git', 'ls-files', '--others', '--exclude-standard', '--', *paths], timeout=120)
    if rc != 0 or rc2 != 0:
        return None
    return sorted(set(out.split()) | set(out2.split()))


def stage_paused(stage):
    """r24: True after recording `stage` PAUSED (miner track paused and no miner source changed, §0.3); False when the
    stage must run (it then logs why when the track is paused)"""
    if not RT or MINER_TRACK[0] != 'paused':
        return False
    paused, why = RT.stage_paused(MINER_TRACK[0], miner_sources_changed(NEW_TESTS_BASE))
    if paused:
        event(stage, 'PAUSED', why=[why], track=MINER_TRACK[1], base=NEW_TESTS_BASE)
        return True
    event(stage, 'INFO', why=why)
    return False


def new_test_names(diff_text):
    """{package dir: [Test names]} added by a unified diff (`+func TestX(`), keyed by the file's directory"""
    out, cur = {}, None
    for l in diff_text.splitlines():
        m = re.match(r'^\+\+\+ b/(.+_test\.go)$', l)
        if m:
            cur = './' + str(Path(m.group(1)).parent) + '/'
            continue
        if l.startswith('+++ ') or l.startswith('--- '):
            cur = None if not l.startswith('--- ') else cur
            continue
        m = re.match(r'^\+func (Test\w+)\(\s*\w+ \*testing\.T\)', l)
        if m and cur:
            out.setdefault(cur, [])
            if m.group(1) not in out[cur]:
                out[cur].append(m.group(1))
    return out


RACE_MARK = re.compile(r'race detected during execution of test|WARNING: DATA RACE')


def classify_runs(out, count):
    """`go test -v -count=N` output -> ({test: {'pass', 'fail'}}, flaky, broken). A test that never reports is
    broken (it did not run). A test that failed with a data race in ANY run is broken, never flaky (r20 merge,
    HR20-6 review: an intermittent race in new code is exactly what -count=3 is for). Pure: the KAT feeds it text."""
    res, racy, race_seen = {}, set(), False
    for line in out.splitlines():
        if RACE_MARK.search(line):
            race_seen = True
        m = re.match(r'^\s*--- (PASS|FAIL|SKIP): (\w+)', line)
        if not m:
            continue
        st, name = m.groups()
        r = res.setdefault(name, {'pass': 0, 'fail': 0})
        if st == 'SKIP':  # R21: an env-gated test (GSPLIT_REAL=1 ...) did report: skipped is not 'never ran'
            r['skip'] = r.get('skip', 0) + 1
            race_seen = False
            continue
        r['pass' if st == 'PASS' else 'fail'] += 1
        if st == 'FAIL' and race_seen:
            racy.add(name)
        race_seen = False
    flaky = sorted(t for t, r in res.items() if r['fail'] and r['pass'] and t not in racy)
    broken = sorted(t for t, r in res.items() if (r['fail'] and not r['pass']) or t in racy)
    return res, flaky, broken


def s3a_package_result(rc, out, names, count):
    """one package's -count=N run -> (record, flaky, broken). A test that never reports is broken (did not run or
    did not build); a failing run in which every test passed (TestMain/init panic, timeout) is broken as
    '<package>' (r20 merge, HR20-6 review: the rc was ignored). Pure."""
    res, fl, br = classify_runs(out, count)
    br += [n for n in names if n not in res]
    if rc != 0 and not fl and not br:
        br.append('<package>')
    return res, fl, br


def skip_only(res, names):
    """R23b: the tests of `names` that reported only SKIP (never a pass or a fail) in a -race run. Pure."""
    return [n for n in names if n in res and res[n].get('skip') and not res[n].get('pass') and not res[n].get('fail')]


def s3a_stage_ok(flaky, broken):
    """S3a passes only when no new test failed in any run: FLAKY is reported separately but fails the stage too
    (r20 merge, HR20-6 review: it used to be INFO only)."""
    return not flaky and not broken


def collect_new_tests(base):
    rc, diff, _ = sh(['git', 'diff', base, '--', '*_test.go'])
    rc2, untracked, _ = sh(['git', 'ls-files', '--others', '--exclude-standard', '--', '*_test.go'])
    for f in untracked.split():
        try:
            diff += f'\n+++ b/{f}\n' + ''.join('+' + l + '\n' for l in (ROOT / f).read_text().splitlines())
        except OSError:
            pass
    return new_test_names(diff)


NORACE_TAG = re.compile(r'^//go:build\s+.*!race\b', re.M)


def race_split(names, sources):
    """R22: (race, norace) — a test defined in a file built only without -race (//go:build !race) never compiles under
    -race, so S3a must run it without -race; under -race it 'never ran' and S3a called it broken (the walletapi
    Test_R22_MultiPayload_Distinct_Blinders, whose package harness races upstream)"""
    norace = set()
    for text in sources:
        if NORACE_TAG.search(text):
            norace |= {n for n in names if re.search(r'^func ' + re.escape(n) + r'\(', text, re.M)}
    return [n for n in names if n not in norace], [n for n in names if n in norace]


def tag_gated_tests(tests):
    """R35 (B382): {pkg: [names]} of the new tests defined in a _test.go file whose //go:build needs a tag `go test`
    never sets by itself (the r35race demonstration): `-run` selects nothing there, so S3a read it broken. One rule:
    harness/intel/coherence_audit.go_tag_gated (the NT1 KAT holds the same rule; test_w2_merge_r35e M4 pins both)."""
    ca, out = None, {}
    for pkg, names in tests.items():
        for f in sorted((ROOT / pkg).glob('*_test.go')):
            t = f.read_text(errors='replace')
            if '//go:build ' not in t:
                continue
            if ca is None:        # loaded only when a build line exists (a copied tree of the KATs carries fbv alone)
                spec = importlib.util.spec_from_file_location('coherence_audit_tags', HARNESS / 'intel/coherence_audit.py')
                ca = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(ca)
            if ca.go_tag_gated(t):
                out.setdefault(pkg, []).extend(n for n in names if re.search(r'^func ' + re.escape(n) + r'\(', t, re.M))
    return {k: v for k, v in out.items() if v}


def s3a_flaky():
    event('flaky', 'START', base=NEW_TESTS_BASE, count=FLAKY_COUNT)
    tests = collect_new_tests(NEW_TESTS_BASE)
    if not tests:
        event('flaky', 'SKIP', why=f'no test added since {NEW_TESTS_BASE}')
        return
    record, flaky, broken = {}, {}, {}
    gated = tag_gated_tests(tests)            # R35 B382: a custom-build-tag demonstration is opt-in, never run here
    if gated:
        event('flaky', 'INFO', opt_in_build_tagged=gated)
    for pkg, names in sorted(tests.items()):
        names = [n for n in names if n not in gated.get(pkg, [])]
        if not names:
            continue
        srcs = [f.read_text(errors='replace') for f in sorted((ROOT / pkg).glob('*_test.go'))]
        res, fl, br = {}, [], []
        for subset, race in zip(race_split(names, srcs), (True, False)):
            if not subset:
                continue
            r1, f1, b1 = {}, [], []
            for part in chunks(subset):
                rc, out, err = sh(['go', 'test', pkg, '-run', '^(' + '|'.join(part) + ')$', f'-count={FLAKY_COUNT}',
                                   *(['-race'] if race else []), '-v'], timeout=1800)
                rp, fp, bp = s3a_package_result(rc, out + err, part, FLAKY_COUNT)
                r1.update(rp)
                f1 += fp or []
                b1 += bp or []
            res.update(r1 if race else {k: dict(v, race=False) for k, v in r1.items()})
            fl += f1 or []
            br += b1 or []
            # R23b: a test that skips itself under -race (t.Skip on race.Enabled: the nbio poller race) reported SKIP 3/3
            # and S3a passed it without one run; it is the timing test -count=3 exists for. Re-run those without -race.
            again = skip_only(r1, subset) if race else []
            if again:
                rc, out, err = sh(['go', 'test', pkg, '-run', '^(' + '|'.join(again) + ')$', f'-count={FLAKY_COUNT}', '-v'],
                                  timeout=1800)
                r2, f2, b2 = s3a_package_result(rc, out + err, again, FLAKY_COUNT)
                res.update({k: dict(v, race=False, race_skipped=True) for k, v in r2.items()})
                fl += f2 or []
                br += b2 or []
        record[pkg] = res
        if fl:
            flaky[pkg] = fl
        if br:
            broken[pkg] = br
    (HARNESS / f'loop/runs/flaky_{TS}.json').write_text(json.dumps({'base': NEW_TESTS_BASE, 'count': FLAKY_COUNT,
                                                                   'tests': record, 'flaky': flaky, 'broken': broken}, indent=1))
    SUMMARY['flaky'] = flaky
    # r24 (B21): label (never excuse) a new test's failure that the known list names; S3a still fails on it
    kf = known_failures()
    labels = {}
    for pkg in sorted(set(flaky) | set(broken)):
        for n in flaky.get(pkg, []) + broken.get(pkg, []):
            if n in kf.get(pkg, {}):
                labels.setdefault(pkg, {})[n] = kf[pkg][n]
    SUMMARY['flaky_known_labels'] = labels
    SUMMARY['skip_only'] = {pkg: [n for n, r in rec.items() if r.get('skip') and not r.get('pass') and not r.get('fail')]
                            for pkg, rec in record.items()}
    SUMMARY['skip_only'] = {k: v for k, v in SUMMARY['skip_only'].items() if v}   # env-gated tests: visible, not hidden
    if not s3a_stage_ok(flaky, broken):
        event('flaky', 'FAIL', broken=broken, flaky=flaky, record=f'harness/loop/runs/flaky_{TS}.json')
        finish(7)
    event('flaky', 'PASS', tests=sum(len(v) for v in tests.values()), flaky=sum(len(v) for v in flaky.values()))


def soundness_module():
    spec = importlib.util.spec_from_file_location('soundness_for_pipeline', HARNESS / 'soundness.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_file_of(pkg, name):
    """repo-relative path of the *_test.go in `pkg` that declares func `name` (None when none does)"""
    rx = re.compile(r'^func ' + re.escape(name) + r'\(', re.M)
    for f in sorted((ROOT / pkg).glob('*_test.go')):
        if rx.search(f.read_text(errors='replace')):
            return str(f.relative_to(ROOT))
    return None


def soundness_record(results, registry, sm, sha=None):
    """{pkg::name: {status, race, file, fingerprint}} from {(pkg, name): (status, race)}; the fingerprint holds the sha256
    of the test's own file and of every watch file of the claims it backs. A test whose file cannot be found is
    MISSING (it cannot back anything). Pure but for the hashing (`sha`)."""
    sha = sha or sm.sha
    out = {}
    for (pkg, name), (status, race) in sorted(results.items()):
        f = test_file_of(pkg, name)
        files = ([f] if f else []) + sm.watch_files(registry, pkg, name)
        out[f'{pkg}::{name}'] = {'status': status if f else 'MISSING', 'race': race, 'file': f,
                                 'fingerprint': {x: sha(ROOT / x) for x in sorted(set(files))}}
    return out


def s3s_soundness():
    """R23b: run every test a soundness-page claim names, record it for G22 (harness/loop/SOUNDNESS_LAST.json)"""
    event('soundness', 'START')
    sm = soundness_module()
    reg = json.loads((HARNESS / 'loop/SOUNDNESS_CLAIMS.json').read_text())
    want = sm.soundness_tests(reg)
    if not want:
        event('soundness', 'FAIL', why='the claim registry names no test: G22 would have nothing to accept')
        finish(14)
    results = {}
    for pkg, tests in sorted(want.items()):
        for race in (True, False):
            names = [n for n, r in tests if r == race]
            if not names:
                continue
            rc, out, err = sh(['go', 'test', pkg, '-run', '^(' + '|'.join(names) + ')$', '-count=1',
                               *(['-race'] if race else []), '-v'], timeout=1800)
            res, fl, br = s3a_package_result(rc, out + err, names, 1)
            for n in names:
                r = res.get(n) or {}
                results[(pkg, n)] = ('PASS' if r.get('pass') and not r.get('fail') else
                                     'SKIP' if r.get('skip') and not r.get('pass') and not r.get('fail') else 'FAIL', race)
    rec = {'run': TS, 'head': sh(['git', 'rev-parse', '--short', 'HEAD'])[1].strip(), 'tests': soundness_record(results, reg, sm)}
    tmp = HARNESS / 'loop/.SOUNDNESS_LAST.json.tmp'
    tmp.write_text(json.dumps(rec, indent=1))
    os.replace(tmp, HARNESS / 'loop/SOUNDNESS_LAST.json')
    bad = {k: v['status'] for k, v in rec['tests'].items() if v['status'] != 'PASS'}
    if bad:
        event('soundness', 'FAIL', not_passed=bad, record='harness/loop/SOUNDNESS_LAST.json')
        finish(14)
    event('soundness', 'PASS', tests=len(rec['tests']), record='harness/loop/SOUNDNESS_LAST.json',
          norace=sorted(k for k, v in rec['tests'].items() if v['race'] is False))


# ───────────────────────────── R35 B370 (HT-01): the S3k KAT pool ─────────────────────────────
# S3k ran the 235 KAT files one at a time: pipeline_20261123T115502 spent 4,911 s in S3k KAT events (and S7 re-ran
# them for another 4,825 s). Each KAT is a standalone process that builds its fixtures in temp dirs, so S3k now runs
# them in a bounded worker pool: the same command, the same hard limit per KAT, one INFO event per KAT as it ends,
# and a verdict that names failures in the serial (sorted) order, so a pool run and a serial run give the same FAIL /
# PASS event. KAT_SERIAL lists the KATs that must run alone, after the pool (shared runtime state, MK3->MK7 class);
# DERO_KAT_JOBS=1 restores the pre-R35 serial order exactly.
KAT_JOBS_MAX = 6
# R36 B430 (full run 14): KATs that write their planted copies BESIDE the real module (the module computes ROOT from
# __file__, so the copy must sit in the same directory) create and delete harness/gametheory/_kat_*.py while they run;
# test_gt_floor_callers_r34h copies harness/gametheory in the pool and hit a vanished _kat_follower_*.py (shutil.Error).
# They run alone, after the pool. test_kat_serial_writers_r36 finds every KAT with that pattern and requires it here.
KAT_SERIAL = ('test_b112_verdict_r36.py', 'test_gt_follower_r36.py', 'test_gt_pool_keeper_r36.py')


def kat_jobs(census, env=None, preflight=None):
    """R35 B370: the S3k worker count, >= 1. DERO_KAT_JOBS (an int >= 1) sets the plan; else half the cores the census
    leaves free (ncpu - miner - foreign - node cores), clamped to [1, KAT_JOBS_MAX]; an unknown census plans 1 (serial,
    never a guess). A plan > 1 then passes heavy_preflight (memory / pressure clamp; injectable)."""
    env = os.environ if env is None else env
    planned = None
    v = str(env.get('DERO_KAT_JOBS') or '').strip()
    if v:
        try:
            planned = max(1, int(v))
        except ValueError:
            planned = None
    if planned is None:
        try:
            n = float(census.get('ncpu') or 0)
            busy = sum(float(census.get(k) or 0) for k in ('miner_cores', 'foreign_cores', 'node_cores'))
        except (AttributeError, TypeError, ValueError):
            n, busy = 0.0, 0.0
        planned = 1 if n <= 0 else int(max(1, min(KAT_JOBS_MAX, (n - busy) // 2)))
    if planned <= 1:
        return 1
    return max(1, int((preflight or heavy_preflight)('kats', planned)))


def kat_pool(items, run, jobs, stop, serial=(), weight=None):
    """R35 B370: yields run(p) for the items, at most `jobs` at a time, in completion order (ties by name). jobs <= 1:
    the given order, one at a time (the pre-R35 loop). Items named in `serial` run after the pool, alone, in the
    given order. weight(p) orders the pool longest first (a shorter stage wall; ties keep the given order). stop() is
    read before each start: once it is true no item starts, the running ones are still yielded (bounded by their own
    limits), so the caller can report every result it collected."""
    items = list(items)
    if jobs <= 1:
        for p in items:
            if stop():
                return
            yield run(p)
        return
    from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
    alone = [p for p in items if p.name in serial]
    pool = [p for p in items if p.name not in serial]
    if weight is not None:
        pool.sort(key=lambda p: -float(weight(p)))
    ex = ThreadPoolExecutor(max_workers=jobs, thread_name_prefix='kat')
    try:
        live, todo = {}, iter(pool)
        while True:
            while len(live) < jobs and not stop():
                p = next(todo, None)
                if p is None:
                    break
                live[ex.submit(run, p)] = p
            if not live:
                break
            fin, _ = wait(list(live), return_when=FIRST_COMPLETED)
            for f in sorted(fin, key=lambda f: live[f].name):
                del live[f]
                yield f.result()
    finally:
        ex.shutdown(wait=True, cancel_futures=True)
    for p in alone:
        if stop():
            return
        yield run(p)


def s3k_kats():
    event('kats', 'START')
    done, failed, tails = {}, [], {}
    kats = sorted((HARNESS / 'kat').glob('test_*.py'))
    if not kats:                                       # R22: zero KAT files passed vacuously
        event('kats', 'FAIL', why='no harness/kat/test_*.py found')
        finish(13)
    _HK = _hangkit()                                   # r29: the same hard limit per KAT as its S7 step (STEP_BUDGETS)
    _sb = _stepbudget()
    try:
        _budgets = _sb.load(ROOT) if _sb else None
    except (OSError, ValueError):
        _budgets = None
    _census = ab_census()                              # r30 post-close (B252f): one census; the limit scales by it
    _cf = contention_factor(_census)
    event('kats', 'INFO', contention_factor=_cf, census={k: _census.get(k) for k in ('ncpu', 'miner_cores', 'foreign_cores', 'node_cores', 'load1')})
    jobs = kat_jobs(_census)                           # R35 B370: the bounded pool (1 = the serial pre-R35 loop)
    event('kats', 'INFO', jobs=jobs, n_kats=len(kats), serial=[q.name for q in kats if q.name in KAT_SERIAL])
    abort, seen = {}, set()
    _KT = _katrace() if globals().get('S7_SKIP', [False])[0] else None   # R36 GT-B109 (--s7-skip): S3k records its PASS digests
    _rs = _KT.newest_readsets(ROOT) if _KT else None
    try:
        _s3k_traces = _KT.load_readsets(_rs) if _rs else {}
    except (OSError, ValueError):
        _s3k_traces = {}
    _s3k_cache = _KT.cache_load(ROOT) if _KT else None

    def one(p):
        limit = step_timeout(str(p.relative_to(ROOT)), _budgets, _HK, _cf)
        t0 = time.monotonic()
        rc, out, err, hung = run_step([sys.executable, '-I', str(p)], limit, sh, _HK)
        return p, t0, rc, out, err, hung

    for p, t0, rc, out, err, hung in kat_pool(kats, one, jobs, lambda: bool(abort), KAT_SERIAL,
                                              lambda q: step_timeout(str(q.relative_to(ROOT)), _budgets, _HK)):
        seen.add(p.name)
        if hung:
            # R35 B388 (CR-3): a hang no longer ends the stage on its own name: no KAT starts after it, the running
            # ones finish, and the one FAIL below names it together with every failure collected before and after
            hung = dict(kat=p.name, why='HUNG' if hung.pop('bound', 'HUNG') == 'HUNG' else 'RSS', **hung)
            event('kats', 'INFO', **hung)
            failed += [p.name]
            tails[p.name] = str(hung.get('tail') or '')[-800:]
            if not abort:
                abort.update(hung)
            continue
        done[p.name] = (out + err).strip().splitlines()[-1:] if (out + err).strip() else []
        # r31 (B250): one INFO event per KAT, so the record shows the stage's work while it runs (a watchdog judging
        # liveness by the log / record saw nothing for 40-76 min and declared closed-loop run 4 STALLED in S3k)
        event('kats', 'INFO', kat=p.name, rc=rc, secs=round(time.monotonic() - t0, 1), last=done[p.name])
        if _s3k_cache is not None:                     # R36 GT-B109: S3k's PASS seeds the S7 skip (same input digest)
            _KT.cache_put(_s3k_cache, p.name, _KT.skip_digest(str(p.relative_to(ROOT)), _s3k_traces.get(p.name), ROOT),
                          rc, f'pipeline-{TS} S3k', done[p.name])
        if rc != 0:
            # r34 close (GT-B118, D-GT-82): a failing KAT no longer ends the stage: every KAT runs and the stage FAILs
            # once naming all of them (run 4 hid 7 failures behind the first; each hidden one cost a ~2 h full run).
            # A hang or an external write still stops at once (resource and safety bounds).
            failed.append(p.name)
            tails[p.name] = (out + err)[-800:]
        ext = fence_check('kats', p.name)                  # r34 (INF-H4)
        if ext and not abort:
            abort.update(kat=p.name, why='external_write', files=ext[:20])
    if _s3k_cache is not None:
        try:
            _KT.cache_write(_s3k_cache, ROOT)
        except OSError as e:
            event('kats', 'INFO', kat_cache_unwritten=f'{type(e).__name__}: {e}')
    rank = {q.name: i for i, q in enumerate(kats)}
    failed.sort(key=rank.get)                          # R35 B370: the serial order, so a pool run names what a serial run names
    if abort:
        # R35 B388 (CR-3): the abort (HUNG / RSS / external_write) names every failure collected, not only its own KAT
        event('kats', 'FAIL', **abort, failed=failed, n_failed=len(failed), n_kats=len(kats),
              not_run=[q.name for q in kats if q.name not in seen], tails={k: v[-400:] for k, v in tails.items()})
        finish(13)
    if failed:
        event('kats', 'FAIL', kat=failed[0], failed=failed, n_failed=len(failed), n_kats=len(kats),
              tail=tails[failed[0]], tails={k: v[-400:] for k, v in tails.items()})
        finish(13)
    event('kats', 'PASS', results=dict(sorted(done.items())))


RESOURCE_INTEL = HARNESS / 'intel/resource_intel.py'     # r27b (B148)


def heavy_preflight(stage, planned, ri=None, r=None):
    """r27b (B148, rft §5 resource hygiene): the resource preflight before a heavy stage. Records one 'preflight' INFO
    event (and, with $DERO_ROUND_NOTES set, one round-notes line) and returns the concurrency the readings allow, >= 1:
    the stage then runs slower, never skipped and never with fewer tests. An unreadable probe returns `planned` (the
    stage runs as before) and says so in the event. ri / r injectable (tests)."""
    try:
        if ri is None:
            spec = importlib.util.spec_from_file_location('resource_intel_fbv', RESOURCE_INTEL)
            ri = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(ri)
        if r is None:
            r = ri.readings(scratch=[], quick=True)
        d = ri.preflight(r, planned, 'jobs')
    except Exception as e:                                   # noqa: BLE001 — a probe failure never blocks a gate
        event('preflight', 'INFO', for_stage=stage, level='unreadable', planned=planned, recommended=planned,
              why=f'{type(e).__name__}: {e}'[:200])
        return planned
    # r28 (B171, full run 1 pipeline_20261106T045640): the field is for_stage; event(stage, status, **kv) already takes
    # 'stage' (the event's own name 'preflight'), so stage=stage raised TypeError at S3b and stopped the full run.
    event('preflight', 'INFO', for_stage=stage, level=d['level'], planned=d['planned'], recommended=d['recommended'],
          reasons=d['reasons'])
    notes = os.environ.get('DERO_ROUND_NOTES')
    if notes:
        try:
            with open(os.path.expanduser(notes), 'a') as f:
                f.write(ri.note_line(f'pipeline {stage}', d) + '\n')
        except OSError:
            pass
    return max(1, d['recommended'])


def race_args(p, cpus, base_timeout=3600):
    """r27b: (extra go test args, timeout) for -p p on a cpus-core box. Pure. p >= cpus is go's default (no flag, the
    timeout as before); a lower p adds -p and scales the timeout by cpus/p, capped at 6 h (same packages, same tests)."""
    if p >= cpus:
        return [], base_timeout
    return ['-p', str(p)], min(6 * 3600, int(base_timeout * cpus / max(1, p)))


def s3b_mutate():
    """every local fix must be caught by its test when it is undone (harness/intel/go_mutations.json)"""
    heavy_preflight('mutate', 1)                             # r27b: go_mutate is serial already: the decision is recorded
    event('mutate', 'START')
    out = HARNESS / f'runtime/gomut_{TS}.json'
    rc, o, e = sh([sys.executable, 'harness/intel/go_mutate.py', '--json', str(out), '--baseline', UPSTREAM_BASE], timeout=7200)
    last = (o + e).strip().splitlines()[-1:] if (o + e).strip() else []
    if rc != 0:
        event('mutate', 'FAIL', last=last, record=str(out.relative_to(ROOT)))
        finish(11)
    event('mutate', 'PASS', last=last, record=str(out.relative_to(ROOT)))


RACE_PKGS = ['./p2p/', './blockchain/', './cmd/derod/rpc/', './dvm/', './block/', './transaction/',
             './cmd/dero-miner/', './cmd/dero-miner/dsa/', './cmd/dero-miner/dsac/', './cmd/dero-miner/astropair/',
             # Round 18 merge (gsplit's real-Metal test skips unless GSPLIT_REAL=1)
             './cmd/dero-miner/gsplit/', './cmd/derod/', './glue/rwc/', './walletapi/rpcserver/', './metrics/',
             # Round 19 merge (walletapi, walletapi/xswd and cmd/simulator stay out: their upstream tests fail under -race on
             # 9703e42 too; their new tests run with -race in NEW_TESTS)
             './p2p/nat/', './cmd/explorer/explorerlib/', './tools/dashboard/', './cmd/dero-wallet-cli/',
             # Round 20 merge
             './glue/httpguard/', './globals/',
             # Round 22 merge (proof/, cryptography/ and rpc/ are consensus packages: only their new tests run, in NEW_TESTS)
             './glue/txcanon/',
             # Round 23 merge
             './glue/emission/', './glue/txprecheck/', './tools/emission-audit/', './walletapi/mnemonics/',
             # Round 23b merge
             './tools/launchd/']


def s3c_race():
    """rpc2 runs every request on its own goroutine: the race detector runs over every package the node's request
    paths touch, not just the new tests"""
    cpus = os.cpu_count() or 1
    pargs, tmo = race_args(heavy_preflight('race', cpus), cpus)     # r27b (B148): -p from the resource preflight
    event('race', 'START', packages=RACE_PKGS, parallel=pargs[1] if pargs else 'default', timeout=tmo)
    rc, o, e = sh(['go', 'test', '-race', '-count=1', *pargs, *RACE_PKGS], timeout=tmo)
    races = (o + e).count('WARNING: DATA RACE')
    oks = re.findall(r'^ok\s+(\S+)', o, re.M)
    if rc != 0 or races:
        # R21: the 800-char tail lost WHICH package/test failed (only the passing packages after it were kept)
        log = HARNESS / f'loop/runs/race_{TS}.log'
        log.write_text(o + e)
        failed = sorted(set(re.findall(r'^(?:FAIL\s+\S+|--- FAIL: \S+|panic: .*)', o + e, re.M)))
        event('race', 'FAIL', races=races, failed=failed[:40], log=str(log.relative_to(ROOT)), tail=(o + e)[-800:])
        finish(12)
    event('race', 'PASS', packages_ok=len(oks), races=0)


def s4_build():
    event('build', 'START')
    STAGE.mkdir(exist_ok=True)
    want_ver = re.search(r'MustParse\("([^"]+)"\)', (ROOT / 'config/version.go').read_text()).group(1)
    built = {}
    global BUILD_DIRTY
    rc, st, _ = sh(['git', 'status', '--porcelain', '--untracked-files=all', '-z'], timeout=60)   # r35: -z (B394)
    BUILD_DIRTY = porcelain_paths(st) if rc == 0 else None   # S6's F7 gate judges the tree the binaries came from
    for name, pkg in BINARIES.items():
        rc, out, err = sh(['go', 'build', '-o', str(STAGE / name), pkg], timeout=1800)
        if rc != 0:
            event('build', 'FAIL', binary=name, err=err[-600:])
            finish(8)
        built[name] = (STAGE / name).stat().st_size
    rc, out, err = sh([str(STAGE / 'derod'), '--version'], timeout=60)
    ver_ok = want_ver in (out + err)
    rc, mh, me = sh([str(STAGE / 'dero-miner'), '--help'], timeout=60)
    miner_flags = {f: f in (mh + me) for f in ('--cpu-max', '--gpu', '--gpu-max', '--sort', '--cpu-qos', '--pair', '--node-rpc-address',
                                               '--gpu-mode', '--metrics-bind',
                                               '--phase-duty', '--supervised',  # r23b payouts (both off by default)
                                               'auto:<floor>')}  # r22: the opt-in duty tuner (--cpu-max/--gpu-max=auto)
    rc, dh, de = sh([str(STAGE / 'derod'), '--help'], timeout=60)
    derod_flags = {f: f in (dh + de) for f in ('--lowlatency', '--p2p-nat', '--fastsync',  # r19: NAT mapping (default off)
                                               # r20: derod log rotation (defaults = upstream 100 MB x 2)
                                               '--log-max-size', '--log-max-backups', '--log-max-age', '--log-compress',
                                               # r22: opt-in GetTransaction cache; --p2p-nat=probe (read-only)
                                               '--rpc-tx-cache', 'probe (read-only')}
    rc, wh, we = sh([str(STAGE / 'dero-wallet-cli'), '--help'], timeout=60)
    wallet_ok = ('rpc-server' in (wh + we) or 'daemon-address' in (wh + we)) and '--xswd-allow-remote' in (wh + we)
    # cross builds (compile only): the miner and derod for Windows, and metrics for js/wasm (r18 DEP-11: the wasm
    # wallet failed to compile on syscall.Statfs)
    cross = {}
    for goos, goarch, pkgs in (('windows', 'amd64', ['./cmd/dero-miner', './cmd/derod', './cmd/dero-wallet-cli']),
                               ('js', 'wasm', ['./metrics/'])):
        rc, o, e = sh(['go', 'build', '-o', os.devnull, *pkgs] if len(pkgs) == 1 else ['go', 'build', *pkgs], timeout=1800,
                      env={'GOOS': goos, 'GOARCH': goarch})
        cross[f'{goos}/{goarch}'] = rc == 0
    if not (ver_ok and all(miner_flags.values()) and all(derod_flags.values()) and wallet_ok and all(cross.values())):
        event('build', 'FAIL', version_ok=ver_ok, miner_flags=miner_flags, derod_flags=derod_flags, wallet_help=wallet_ok, cross=cross,
              derod_version_output=(out + err)[-200:])
        finish(8)
    event('build', 'PASS', sizes=built, version=want_ver, miner_flags=miner_flags, derod_flags=derod_flags, wallet_help=wallet_ok,
          cross=cross)


BUILD_DIRTY = None                   # S4: the dirty paths at build time (None = unknown -> F7 is strict)
BENCH_LOCK = None                    # --benchlock: the machine-wide lock file benchlock.py uses
NO_BENCHLOCK = False                 # --no-benchlock: the operator ran S4b unlocked ON PURPOSE (recorded, not failed)
BENCH_THREADS = 4                    # live-box rule (R19): CPU benches at <= 6 threads; H/cpu-s barely moves with threads
CONTENDED_OK = False                 # --contended-ok: a REFUSED (contended) A/B is recorded and the run goes on
CENSUS_S = 5.0                       # seconds between the two ps samples of one census


def _contention():
    spec = importlib.util.spec_from_file_location(f'contention_for_pipeline_{id(HARNESS)}', HARNESS / 'intel/contention.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def ab_census(measure=None):
    """one read-only census with the live miner's caps (contention.measure), or {'contended': None, 'why'}"""
    try:
        CT = _contention()
        return (measure or (lambda: CT.measure(CENSUS_S, *CT.miner_caps())))()
    except Exception as e:                                         # noqa: BLE001 — unknown is said, and judged contended
        return {'contended': None, 'why': f'census failed: {type(e).__name__}: {e}'}


def ab_contention(before, after):
    """the A/B's contention from the census before and after it. Pure. An unknown census counts as contended: an A/B
    whose box state nobody measured cannot claim a gain or a regression either."""
    cs = [c for c in (before, after) if c is not None]
    cont = any(c.get('contended') is not False for c in cs) or not cs
    why = ' | '.join(f"{k}: {(c or {}).get('why')}" for k, c in (('before', before), ('after', after)) if c is not None)
    slim = lambda c: None if c is None else {k: c.get(k) for k in ('contended', 'foreign_cores', 'miner_cores', 'budget_cores',
                                                                   'headroom_cores', 'load1', 'law_loss_hs')}
    return {'contended': cont, 'why': why or 'no census', 'before': slim(before), 'after': slim(after)}


@contextlib.contextmanager
def bench_lock():
    """hold the machine-wide bench lock (fcntl.flock on the same file as benchlock.py) for one bench, if configured"""
    if not BENCH_LOCK:
        yield
        return
    with open(BENCH_LOCK, 'w') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def parse_bench(out, threads):
    """(hashes per CPU-second, wall H/s) from the --bench table row for `threads` (columns: threads, duration,
    hashes, per-hash, H/cpu-s, H/s). H/cpu-s is None for builds before r18 (5 columns) or a '-' (no CPU clock)."""
    rows = [l.split() for l in out.splitlines() if re.match(rf'^\s*{threads}\s+\S+\s+\d+\s', l)]
    if not rows:
        return None, None
    r = rows[-1]
    wall = float(r[-1])
    cpu = float(r[-2]) if len(r) >= 6 and r[-2] != '-' else None
    return cpu, wall


def sort_impl(out):
    """the suffix sorter a run really used, from its 'suffix sort' log line (cmd/dero-miner/fastsort.go
    install_fast_sort): 'native C', 'Go' or 'SA-IS'; builds before r16 had only the Go port and print no impl.
    None when the line is missing (a pre-r14 build, or the output was cut)."""
    m = re.search(r'suffix sort\s+\{"using": "([^"]*)"', out)
    if not m:
        return None
    u = m.group(1)
    if not u.startswith('descriptor sort'):
        return 'SA-IS'
    return u[len('descriptor sort, '):].split(' (')[0] if u.startswith('descriptor sort, ') else 'Go'


def like_for_like(runs):
    """staged vs installed per --sort mode, only where both builds used the SAME sorter. `runs` maps
    mode -> {'staged': [(h_per_cpu_s, impl)], 'installed': [...]}. Returns {'ratio', 'mode', 'impl', 'per_mode', 'why'}:
    the ratio of medians for the first mode (auto, then descriptor) whose sorters agree on every run, else None with why.
    Pure, so the KAT can feed it the r20 numbers."""
    per, pick = {}, None
    for mode in ('auto', 'descriptor'):
        r = runs.get(mode) or {}
        st, inst = r.get('staged') or [], r.get('installed') or []
        si, ii = {i for _, i in st}, {i for _, i in inst}
        ms, mi = median([c for c, _ in st]), median([c for c, _ in inst])
        same = len(si) == 1 and si == ii and None not in si
        per[mode] = {'staged': ms, 'installed': mi, 'staged_sort': sorted(map(str, si)), 'installed_sort': sorted(map(str, ii)),
                     'like_for_like': same, 'ratio': round(ms / mi, 3) if same and ms and mi else None}
        if pick is None and per[mode]['ratio'] is not None:
            pick = mode
    if pick is None:
        return {'ratio': None, 'mode': None, 'impl': None, 'per_mode': per,
                'why': 'no --sort mode where the staged and installed builds used the same sorter: ' +
                       '; '.join(f"{m}: staged {v['staged_sort']} vs installed {v['installed_sort']}" for m, v in per.items())}
    return {'ratio': per[pick]['ratio'], 'mode': pick, 'impl': per[pick]['staged_sort'][0], 'per_mode': per, 'why': None}


def bench_run(binary, threads, *extra):
    with bench_lock():
        rc, out, err = sh([str(binary), '--bench', f'--mining-threads={threads}', '--cpu-max=100', *extra], timeout=1800)
    return rc, out + err


def bench_rate(binary, sort, threads):
    """wall H/s at `threads` threads (kept for the record; not a gate metric since R19)"""
    return parse_bench(bench_run(binary, threads, f'--sort={sort}')[1], threads)[1]


def bench_cpu_rate(binary, sort, threads):
    """hashes per CPU-second at `threads` threads (r18+ --bench prints it before the wall H/s), or None for older
    builds. Load-invariant on this shared box: the same binary's 10-thread wall H/s spanned 5,880-12,771 in Round 18
    while H/cpu-s stayed 2,275-2,360, and the r17 wall x1.59 at 2 threads was off-CPU waiting, not cheaper hashes."""
    return parse_bench(bench_run(binary, threads, f'--sort={sort}')[1], threads)[0]


def split_bench(binary, threads):
    """the CPU side of --gpu-mode=split (r19+ --bench --gpu-mode=split): {'h_per_cpu_s', 'wall_hs', 'declined'} or
    {'skip': why}. Builds before r19 ignore --gpu-mode under --bench (r18) or reject it in docopt (r17-); the marker
    line 'split: CPU side only' tells a real split bench from a plain one. R21: 'sort' is the sorter it used."""
    rc, out = bench_run(binary, threads, '--gpu-mode=split')
    if 'split: off' in out:
        return {'skip': re.search(r'split: off \(([^)]*)', out).group(1)}
    if 'split: CPU side only' not in out:
        return {'skip': 'this build has no split bench (pre-r19)'}
    cpu, wall = parse_bench(out, threads)
    m = re.search(r'split: declined sorts (\d+)', out)
    return {'h_per_cpu_s': cpu, 'wall_hs': wall, 'declined': int(m.group(1)) if m else None, 'sort': sort_impl(out)}


LIVE_SPLIT_MAX_AGE_H = 1.0           # a split reading older than this says nothing about the build being judged


def live_split_reading(snaps=None, now=None):
    """the GPU side of split, as the LIVE miner measured it (newest miner_intel snapshot) — never benched here.
    R21: 'LIVE' only when the snapshot is fresh and its current run has split windows; r20 recorded status LIVE with
    every number null from a 4-hour-old snapshot taken 1 s after a miner start (minerintel_20261028T083247: lines 0)."""
    snaps = sorted((HARNESS / 'runtime').glob('minerintel_*.json')) if snaps is None else sorted(snaps)
    if not snaps:
        return {'status': 'SKIP', 'why': 'no miner_intel snapshot yet (harness/intel/miner_intel.py)'}
    d = json.loads(Path(snaps[-1]).read_text())
    run = (d.get('runs') or [{}])[-1]
    sp = run.get('split') or {}
    rg = sp.get('regime') or {}
    now = time.time() if now is None else now
    try:
        age_h = round((now - datetime.datetime.fromisoformat(d['captured']).timestamp()) / 3600, 2)
    except (KeyError, ValueError):
        age_h = None
    rec = {'snapshot': Path(snaps[-1]).name, 'age_h': age_h, 'version': run.get('version'), 'gpu_mode': run.get('gpu_mode'),
           'staged_mean_hs': sp.get('staged_mean'), 'total_mean_hs': (run.get('hashrate') or {}).get('mean'),
           'drop_fraction': sp.get('drop_fraction'), 'restarts': sp.get('restarts_last'), 'regime': rg.get('regime'),
           'cpu_backlog_fraction': rg.get('cpu_backlog_fraction'), 'windows': rg.get('windows')}
    if age_h is None or age_h > LIVE_SPLIT_MAX_AGE_H:
        return {'status': 'STALE', 'why': f'snapshot {age_h} h old (> {LIVE_SPLIT_MAX_AGE_H} h): run miner_intel first', **rec}
    if not sp.get('lines') or sp.get('staged_mean') is None:
        return {'status': 'NO_DATA', 'why': 'the current run has no GPU split window yet', **rec}
    return {'status': 'LIVE', **rec}


def median(v):
    v = sorted(x for x in v if x is not None)
    return v[len(v) // 2] if v else None


def judge_minerbench(res_cpu, lfl, split, full_cpu, locked=True, contended=False):
    """the S4b verdict from H/cpu-s readings alone: (ok, reasons). Pure, so the KAT can feed it numbers.
    `lfl` is like_for_like(): the staged/installed ratio exists only where both used the same sorter (R21).
    R23 `contended`: the box was contended, so no RATIO is judged (a ratio would be a gain or regression claim); the
    correctness checks still are. The caller turns (True, []) under contention into REFUSED, never PASS."""
    why = []
    if not locked:
        why.append('benches ran without the machine-wide bench lock (pass --benchlock FILE, or --no-benchlock on purpose)')
    ds, ss = median(res_cpu.get('descriptor', [])), median(res_cpu.get('sais', []))
    if ds is None or ss is None:
        why.append(f'descriptor {ds} / SA-IS {ss}: a sorter bench printed no H/cpu-s')
    elif ds <= ss and not contended:
        why.append(f'descriptor {ds} H/cpu-s does not beat SA-IS {ss}')
    pm = lfl.get('per_mode', {})
    st = (pm.get('auto') or {}).get('staged')
    if st is None:
        why.append('the staged build printed no H/cpu-s')
    elif lfl.get('ratio') is not None and lfl['ratio'] < 0.93 and not contended:
        why.append(f"staged is {lfl['ratio']:.3f} x the installed build with the same sorter ({lfl['mode']}: {lfl['impl']})")
    # r21 merge (HR21-1 verifier: no like-for-like mode used to wave a regression through). The staged build is THIS
    # tree: it always prints its 'suffix sort' line, so a missing sorter is a cut or changed output, never an old build.
    if any(s == 'None' for v in pm.values() for s in (v.get('staged_sort') or [])):
        why.append("the staged build printed no 'suffix sort' line: its sorter is unknown, so no like-for-like comparison")
    elif lfl.get('ratio') is None and any(s != 'None' for v in pm.values() for s in (v.get('installed_sort') or [])):
        # an installed build that names its sorter (r16+) can always be compared under one of the two modes
        why.append(f"no like-for-like staged/installed comparison: {lfl.get('why')}")
    if 'skip' in split:
        # the staged build is THIS tree (r19+): it has the split bench, so a skip is a broken bench, not an old build
        why.append(f"the staged build skipped the split bench: {split['skip']}")
    else:
        sc = split.get('h_per_cpu_s')
        if sc is None:
            why.append('split bench printed no H/cpu-s')
        elif split.get('declined'):
            why.append(f"split bench declined {split['declined']} sorts")
        elif full_cpu is not None and sc <= full_cpu and not contended:
            why.append(f'split CPU side {sc} H/cpu-s does not beat a full CPU hash {full_cpu}')
        if split.get('installed_h_per_cpu_s') and sc and sc / split['installed_h_per_cpu_s'] < 0.93 and \
                split.get('installed_sort') == split.get('sort') and not contended:
            why.append(f"split CPU side {sc} is {sc / split['installed_h_per_cpu_s']:.3f} x the installed build's")
    return not why, why


def s4b_miner():
    """the miner, gated on hashes per CPU-second (R19): sorter, staged vs installed, and the split CPU side. Every
    bench holds the bench lock; nothing here starts gpu_split_server or touches Metal."""
    if stage_paused('minerbench'):                       # r24: the miner track is paused (artifacts/dero-rft.md §0.3)
        return
    event('minerbench', 'START', threads=BENCH_THREADS, lock=BENCH_LOCK or ('none (--no-benchlock)' if NO_BENCHLOCK else 'none'))
    c_before = ab_census()
    rounds, threads = 3, BENCH_THREADS     # --bench hashes a fixed 1000 inputs per thread
    res = {'sais': [], 'descriptor': []}
    res_cpu = {'sais': [], 'descriptor': []}
    for _ in range(rounds):
        for sort in ('sais', 'descriptor'):
            cpu, wall = parse_bench(bench_run(STAGE / 'dero-miner', threads, f'--sort={sort}')[1], threads)
            res[sort].append(wall)
            res_cpu[sort].append(cpu)
    if any(v is None for vs in res.values() for v in vs):
        event('minerbench', 'FAIL', rates=res, why='a bench run printed no rate row')
        finish(13)
    with bench_lock():
        rc, out, err = sh([str(STAGE / 'dero-miner'), '--bench', '--mining-threads=1'], timeout=600)
    installed = 'descriptor sort' in (out + err) and 'self-test passed' in (out + err)
    # bench a COPY of the installed miner: builds before r16 open <exe>.log with os.Create even under --bench, and
    # the live miner writes bin/dero-miner.log, so benching bin/dero-miner itself wiped the live log (Round 16)
    installed_copy = STAGE / 'dero-miner.installed'
    shutil.copy2(BIN / 'dero-miner', installed_copy)
    # R21: like for like — both builds under the SAME --sort, interleaved, each run's sorter read back from its output
    prev, prev_cpu = {'installed': [], 'staged': []}, {'installed': [], 'staged': []}
    lfl_runs = {m: {'installed': [], 'staged': []} for m in ('auto', 'descriptor')}
    for _ in range(rounds):
        for sort in ('auto', 'descriptor'):
            for k, b in (('installed', installed_copy), ('staged', STAGE / 'dero-miner')):
                out = bench_run(b, threads, f'--sort={sort}')[1]
                cpu, wall = parse_bench(out, threads)
                lfl_runs[sort][k].append((cpu, sort_impl(out)))
                if sort == 'auto':
                    prev[k].append(wall)
                    prev_cpu[k].append(cpu)
    lfl = like_for_like(lfl_runs)
    # split mode, CPU side: staged (and the installed build when it has the bench), interleaved
    sp, sp_inst = [], []
    for _ in range(rounds):
        sp.append(split_bench(STAGE / 'dero-miner', threads))
        sp_inst.append(split_bench(installed_copy, threads))
    split = next((x for x in sp if 'skip' in x), None) or {
        'h_per_cpu_s': median([x['h_per_cpu_s'] for x in sp]), 'wall_hs': median([x['wall_hs'] for x in sp]),
        'declined': max((x['declined'] or 0) for x in sp), 'runs': sp, 'sort': sp[0].get('sort')}
    if 'skip' not in split and not any('skip' in x for x in sp_inst):
        split['installed_h_per_cpu_s'] = median([x['h_per_cpu_s'] for x in sp_inst])
        split['installed_sort'] = sp_inst[0].get('sort')
    elif 'skip' not in split:
        split['installed'] = next(x['skip'] for x in sp_inst if 'skip' in x)
    full_cpu = median(prev_cpu['staged'])
    cont = ab_contention(c_before, ab_census())
    ok, why = judge_minerbench(res_cpu, lfl, split, full_cpu, locked=bool(BENCH_LOCK) or NO_BENCHLOCK, contended=cont['contended'])
    rc, bi, be = sh(['go', 'version', '-m', str(STAGE / 'dero-miner')], timeout=60)
    pgo = re.search(r'-pgo=(\S+)', bi)
    med_cpu = {k: median(v) for k, v in res_cpu.items()}
    rec = dict(threads=threads, metric='hashes per CPU-second', h_per_cpu_s=res_cpu, median_h_per_cpu_s=med_cpu,
               ratio_cpu=round(med_cpu['descriptor'] / med_cpu['sais'], 2) if all(med_cpu.values()) else None,
               wall_rates_hs=res, prev_h_per_cpu_s=prev_cpu, prev_wall_hs=prev,
               vs_installed_cpu=lfl['ratio'], vs_installed_mode=lfl['mode'], vs_installed_sort=lfl['impl'],
               vs_installed_per_mode=lfl['per_mode'], vs_installed_why=lfl['why'],
               split_cpu_side=split, split_gpu_side=live_split_reading(),
               selftest_installed=installed, pgo=pgo.group(1) if pgo else 'none')
    rec['contention'] = cont
    if not ok or not installed:
        event('minerbench', 'FAIL', why=why + ([] if installed else ['the staged miner did not install the descriptor sort']),
              correctness_fail=bool(cont['contended']), **rec)
        finish(13)
    if cont['contended']:
        event('minerbench', 'REFUSED', why=[f"contended box: the ratios are not evidence ({cont['why']})"], **rec)
        if not CONTENDED_OK:
            finish(13)
        return
    event('minerbench', 'PASS', **rec)


GPU_SERVER = 'gpu_split_server'
GPU_DIR = ROOT / 'gpu-miner-poc'
GPU_BENCH = None                     # --gpu-bench: 'run' | 'off' (--no-gpu-bench) | None (judge the change)
GPU_GEOM = '512,6,3'                 # 512 nonces x ~12 us busy/hash ~ 6 ms per command buffer (live-box rule <= 8 ms)
GPU_BENCH_MAX = 50                   # --gpu-max for the bench server: the live split keeps the other half
GPU_RATIO_MIN = 0.93


def swift_change(stamps_text, src_bytes, name=GPU_SERVER):
    """{'changed': True/False/None, 'why'}: the server source vs the source hash its BUILD_STAMPS line recorded
    (gpu-miner-poc/build.sh). None = no stamp line (cannot tell: treated as changed by judge_gpubench). Pure."""
    import hashlib
    have = hashlib.sha256(src_bytes).hexdigest()
    for l in stamps_text.splitlines():
        f = l.split()
        if len(f) >= 3 and f[0] == name and not l.startswith('#'):
            return {'changed': f[1] != have, 'why': f"{name}.swift sha256 {have[:12]} vs stamped {f[1][:12]}"}
    return {'changed': None, 'why': f'no BUILD_STAMPS line for {name}'}


def parse_capacity(out):
    """the median staged H/s TestGPUCapacity printed ('GPU CAPACITY geom ... median N staged H/s'), or None"""
    m = re.search(r'GPU CAPACITY geom \S+ gpu-max \d+ .*?: median (\d+) staged H/s', out)
    return int(m.group(1)) if m else None


def judge_gpubench(change, mode, ab=None, contended=False):
    """S4c verdict: (status PASS|FAIL|SKIP|REFUSED, reasons). Pure. `ab` = {'bitexact': bool, 'staged': [..],
    'installed': [..], 'disturbed': bool} from a --gpu-bench run. R23: an UNCHANGED server with --gpu-bench is a
    self-A/B (same source): it must also land inside [GPU_RATIO_MIN, 1/GPU_RATIO_MIN], or the bench's own noise is wider
    than the gate. `contended`: no ratio is judged; an otherwise clean run is REFUSED, never PASS."""
    self_ab = change.get('changed') is False
    if self_ab and mode != 'run':
        return 'SKIP', [f"server source unchanged since its recorded build ({change['why']})"]
    if mode == 'off':
        return 'SKIP', [f"--no-gpu-bench on purpose although the server changed ({change['why']})"]
    if mode != 'run' or ab is None:
        return 'FAIL', [f"the GPU server changed ({change['why']}) and its GPU side was not benched: pass --gpu-bench "
                        '(or --no-gpu-bench on purpose)']
    why = []
    if ab.get('disturbed'):
        why.append('the live GPU split was disturbed (gpu_watch exit 99): STOP all GPU work')
    if not ab.get('bitexact'):
        why.append('the staged server is not bit-exact (TestRealGPUBitExact failed)')
    st, ins = median(ab.get('staged') or []), median(ab.get('installed') or [])
    # R22 (measured): TestGPUCapacity PASSES while its server cannot start — 'median 0 staged H/s', Restarts:5, when
    # loop_ops.metal.inc is not next to the binary. A zero rate is a failed arm, never a ratio (and never a /0).
    if None in (st, ins) or any(x is None or x <= 0 for x in (ab.get('staged') or []) + (ab.get('installed') or [])):
        why.append(f'a capacity run printed no rate or 0 (staged {ab.get("staged")}, installed {ab.get("installed")})')
    elif contended:
        pass
    elif st / ins < GPU_RATIO_MIN:
        why.append(f'staged server {st} vs installed {ins} staged H/s = x{st / ins:.3f} < {GPU_RATIO_MIN} (interleaved, quiet box)')
    elif self_ab and st / ins > 1 / GPU_RATIO_MIN:
        why.append(f'self-A/B of one source: x{st / ins:.3f} > {1 / GPU_RATIO_MIN:.3f} — the bench noise is wider than the gate')
    if why:
        return 'FAIL', why
    if contended:
        return 'REFUSED', ['contended box: the GPU A/B ratio is not evidence (correctness checks passed)']
    return 'PASS', ([f'self-A/B (unchanged source) x{st / ins:.3f}'] if self_ab else [])


def gpu_run(cmd, env):
    """one GPU command under the bench lock and gpu_watch (99 = the live split was disturbed)"""
    with bench_lock():
        return sh(['nice', '-n', '15', sys.executable, '-I', str(HARNESS / 'intel/gpu_watch.py'), 'run', '--', *cmd],
                  timeout=1800, env=env)


def s4c_gpubench():
    if stage_paused('gpubench'):                         # r24: the miner track is paused (artifacts/dero-rft.md §0.3)
        return
    src = GPU_DIR / f'{GPU_SERVER}.swift'
    stamps = GPU_DIR / 'BUILD_STAMPS'
    change = swift_change(stamps.read_text() if stamps.exists() else '', src.read_bytes() if src.exists() else b'')
    mode = GPU_BENCH
    st, why = judge_gpubench(change, mode)
    if mode != 'run' or st == 'SKIP':
        event('gpubench', st, why=why, change=change)
        if st == 'FAIL':
            finish(14)
        return
    STAGE.mkdir(parents=True, exist_ok=True)
    event('gpubench', 'START', change=change, geom=GPU_GEOM, gpu_max=GPU_BENCH_MAX,
          kind='self-A/B (unchanged source)' if change.get('changed') is False else 'staged vs installed')
    c_before = ab_census()
    staged, installed = STAGE / GPU_SERVER, STAGE / f'{GPU_SERVER}.installed'
    rc, o, e = sh(['nice', '-n', '15', 'xcrun', 'swiftc', '-O', str(src), '-o', str(staged)], timeout=1800)
    if rc != 0:
        event('gpubench', 'FAIL', why=['xcrun swiftc failed'], err=(o + e)[-600:])
        finish(14)
    shutil.copy2(GPU_DIR / GPU_SERVER, installed)
    # the server reads loop_ops.metal.inc from its working directory, which the engine sets to the binary's directory
    # (gsplit/engine.go p.cmd.Dir = filepath.Dir(bin)): without it every start dies and the capacity test reads 0
    shutil.copy2(GPU_DIR / 'loop_ops.metal.inc', STAGE / 'loop_ops.metal.inc')
    base = {'GSPLIT_REAL': '1', 'GOFLAGS': '-p=4'}
    ab = {'staged': [], 'installed': [], 'disturbed': False}
    rc, o, e = gpu_run(['go', 'test', './cmd/dero-miner/gsplit/', '-run', '^TestRealGPUBitExact$', '-count=1', '-v'],
                       {**base, 'GSPLIT_BIN': str(staged)})
    ab['bitexact'] = rc == 0 and '--- PASS: TestRealGPUBitExact' in o + e
    ab['disturbed'] |= rc == 99
    ab['live_split'] = 'absent' if '[gpu_watch] live_split: absent' in o + e else 'present'   # r30 B258
    for k in range(3):
        if ab['disturbed']:
            break
        order = (('staged', staged), ('installed', installed)) if k % 2 == 0 else (('installed', installed), ('staged', staged))
        for name, b in order:
            rc, o, e = gpu_run(['go', 'test', './cmd/dero-miner/gsplit/', '-run', '^TestGPUCapacity$', '-count=1', '-v'],
                               {**base, 'GSPLIT_HARNESS': '1', 'GSPLIT_BIN': str(b), 'GSPLIT_GEOMS': GPU_GEOM,
                                'GSPLIT_GPUMAX': str(GPU_BENCH_MAX)})
            ab['disturbed'] |= rc == 99
            ab[name].append(parse_capacity(o + e))
            if ab['disturbed']:
                break
    cont = ab_contention(c_before, ab_census())
    st, why = judge_gpubench(change, mode, ab, contended=cont['contended'])
    event('gpubench', st, why=why, change=change, contention=cont, correctness_fail=st == 'FAIL' and bool(cont['contended']),
          kind='self' if change.get('changed') is False else 'changed', **ab)
    if st == 'FAIL' or (st == 'REFUSED' and not CONTENDED_OK):
        finish(14)


def clone_datadir(dst):
    """APFS-clone the live datadir in DEPENDENCY order. `cp -c -R` walks alphabetically (balances, bltx_store,
    topo.map), so topo.map — the index — was copied last, ~65 s after bltx_store, and could name blocks whose files
    the clone never got: every GetInfo then panicked in Load_Block_Timestamp (2026-10-21; the OLD binary failed
    identically on that clone, so it was the copy, not the code). Copy the index first and everything it points at
    afterwards: each later copy is a superset of what the earlier one references."""
    dst.mkdir(parents=True)
    order = ['topo.map', 'balances', 'bltx_store'] + sorted(p.name for p in LIVE_DATA.iterdir()
                                                           if p.name not in ('topo.map', 'balances', 'bltx_store'))
    for name in order:
        src = LIVE_DATA / name
        if not src.exists():
            continue
        rc, out, err = sh(['cp', '-c', '-R', str(src), str(dst / name)], timeout=3600)
        if rc != 0:
            return f'{name}: {err[-200:]}'
    return None


# RPC methods this round adds, mapped to the probe key that records them. The control (the build running before)
# must answer "no such method" for each; the candidate must answer. Update this per round.
# Round 14 adds no RPC method (its change is miner-side; derod only gains a nil hook), so the probe has nothing to
# tell the builds apart by and control_differs is vacuously true; S4b is that round's behavioural evidence instead.
# r23c: a round lists its methods in harness/round.json (rounds[current].new_rpc_methods, {method: probe key});
# feature_probes asks both shadows for each one, so adding a method no longer needs a code change here.
ROUND_NEW_METHODS = dict(CUR_ROUND.get('new_rpc_methods') or {})


def registration_tx():
    """a registration tx id from the live tx store: 101-byte files whose id starts 000000 (discovery datadir-01)"""
    for p in (LIVE_DATA / 'bltx_store').rglob('000000*.tx'):
        if p.stat().st_size == 101:
            return p.stem
    return None


def feature_probes(nodes):
    """what this round changes in observable behaviour, asked of both shadows: the candidate must show it, the
    control (the build running before) shows what was wrong"""
    out = {}
    reg = registration_tx()
    for k, n in nodes.items():
        p = {}
        try:
            body = json.dumps({'jsonrpc': '2.0', 'id': '1', 'method': 'DERO.GetSyncInfo'}).encode()
            r = json.loads(urllib.request.urlopen(urllib.request.Request(n['rpc'], data=body,
                           headers={'Content-Type': 'application/json'}), timeout=8).read())
            p['getsyncinfo'] = (r.get('result') or {}).get('status') or ('error: ' + str(r.get('error'))[:80])
        except Exception as e:                                              # noqa: BLE001
            p['getsyncinfo'] = f'error: {e}'[:100]
        if reg:
            body = json.dumps({'jsonrpc': '2.0', 'id': '1', 'method': 'DERO.GetTransaction',
                               'params': {'txs_hashes': [reg]}}).encode()
            r = json.loads(urllib.request.urlopen(urllib.request.Request(n['rpc'], data=body,
                           headers={'Content-Type': 'application/json'}), timeout=8).read())
            err = str(r.get('error') or '')
            p['registration_tx'] = 'ok' if r.get('result') else 'error: ' + err[:60]
            p['stack_in_error'] = 'goroutine' in err
        gi = rpc(n['rpc'], 'DERO.GetInfo') or {}
        p['target_height'] = gi.get('target_height')
        try:
            body = json.dumps({'jsonrpc': '2.0', 'id': '1', 'method': 'DERO.GetMiningOutcome'}).encode()
            r = json.loads(urllib.request.urlopen(urllib.request.Request(n['rpc'], data=body,
                           headers={'Content-Type': 'application/json'}), timeout=8).read())
            res_ = r.get('result')
            p['mining_outcome'] = ('ok' if isinstance(res_, dict) and {'submitted', 'paid', 'orphaned', 'pending'} <= set(res_)
                                   else 'error: ' + str(r.get('error'))[:60])
        except Exception as e:                                              # noqa: BLE001
            p['mining_outcome'] = f'error: {e}'[:80]
        si = rpc(n['rpc'], 'DERO.GetSyncInfo') or {}
        p['inbound'] = si.get('inbound')
        for meth, key in ROUND_NEW_METHODS.items():                  # r23c: this round's methods, from round.json
            if key in p:                 # r23c review: a specific probe above (e.g. mining_outcome) already judged it
                continue
            try:
                body = json.dumps({'jsonrpc': '2.0', 'id': '1', 'method': meth}).encode()
                r = json.loads(urllib.request.urlopen(urllib.request.Request(n['rpc'], data=body,
                               headers={'Content-Type': 'application/json'}), timeout=8).read())
                p[key] = 'ok' if 'result' in r and not r.get('error') else 'error: ' + str(r.get('error'))[:80]
            except Exception as e:                                          # noqa: BLE001
                p[key] = f'error: {e}'[:80]
        out[k] = p
    c = out.get('candidate', {})
    out['candidate_ok'] = (c.get('getsyncinfo') == 'synced' and c.get('registration_tx') == 'ok'
                           and not c.get('stack_in_error') and (c.get('target_height') or 0) > 0
                           and c.get('mining_outcome') == 'ok'
                           and str(c.get('inbound') or '').startswith(('unknown', 'reachable', 'unreachable')))
    k = out.get('control', {})
    # the probe must tell the two builds apart on what THIS round adds: the control lacks each method in
    # ROUND_NEW_METHODS. (Round 13's first run hard-coded Round 12's difference and failed for that reason alone.)
    out['control_differs'] = all('no such method' in str(k.get(key)) for key in ROUND_NEW_METHODS.values())
    out['candidate_ok'] = (out['candidate_ok'] and out['control_differs']
                           and all(c.get(key) == 'ok' for key in ROUND_NEW_METHODS.values()))   # r23c: and answers
    out['registration_tx'] = reg
    return out


def _census(logf):
    """What a shadow printed, by class. A recovered panic in the mining-template path that reads a missing block
    snapshot is a CLONE ARTIFACT: an APFS clone of a datadir that is being written can catch the newest block
    before its snapshot record lands (first seen 2026-10-21, 129 lines that stopped once that block left the
    20-block template history). It is classified separately so the control can show whether the old binary does
    the same."""
    census, artifacts, panics, first, last = {}, 0, 0, None, None
    for line in (logf.read_text(errors='replace').splitlines() if logf.exists() else []):
        try:
            d = json.loads(line)
        except Exception:                                                   # noqa: BLE001
            continue
        m = d.get('M', '')
        if 'Recovered' in m and 'Create_new_miner_block' in str(d.get('stack', '')) and 'file does not exist' in str(d.get('error', '')):
            artifacts += 1
            first, last = first or d['T'], d['T']
            continue
        if d.get('L') in ('ERROR', 'WARN') or any(x in m for x in ('peer could not serve', 'connection closed during',
                                                                     'SC reverted for an anonymous', 'SC install rejected')):
            key = f"{d.get('L')} {d.get('C')} {m.strip()[:60]}"
            census[key] = census.get(key, 0) + 1
            if 'Recover' in m:
                panics += 1
    return {'census': census, 'clone_artifacts': artifacts, 'artifact_window': [first, last], 'other_panics': panics}


def shadow_teardown(nodes, base):
    """r26 B98: the teardown every S5 exit runs (PASS, FAIL and each early finish(9)). Stops every shadow derod still
    running (an early FAIL in the warm-up or in a re-clone left the OTHER node running), then removes each node's APFS
    data clone (`<base>/<node>/data`, ~19 GB once the clone diverges) and the copied binary, and keeps the evidence
    (console.txt, derod.log). A failed S5 kept the whole tree before (2026-11-03: 19 GB removed by hand). Returns the
    removed paths."""
    for n in (nodes or {}).values():
        p = n.get('proc')
        if p is None or p.poll() is not None:
            continue
        try:
            p.stdin.write(b'exit\n')
            p.stdin.flush()
            p.wait(timeout=60)
        except Exception:                                                   # noqa: BLE001
            p.send_signal(signal.SIGINT)
            try:
                p.wait(timeout=30)
            except Exception:                                               # noqa: BLE001
                p.kill()
                p.wait(timeout=30)
    removed = []
    base = Path(base)
    if base.is_dir():
        for d in sorted(x for x in base.iterdir() if x.is_dir()):
            for junk in (d / 'data', d / 'derod'):
                if junk.is_dir():
                    shutil.rmtree(junk, ignore_errors=True)
                elif junk.exists():
                    junk.unlink()
                else:
                    continue
                removed.append(str(junk))
    return removed


def record_cmds(nodes, salt=None):
    """r26 (B119 class): the shadow command lines as the TRACKED record holds them. The candidate dials the live node's
    LAN address (`--add-exclusive-node=<lan>:11011`), and every shadow_*.json since R24 carried it raw; each token now
    goes through kit/privkit.scrub_argv (pseudonymised address, home path ~). The live command list is unchanged."""
    sys.path.insert(0, str(HARNESS / 'kit'))
    try:
        import privkit
        salt = salt or privkit.load_salt()
        return {k: [privkit.scrub_argv(str(t), salt) for t in n.get('cmd') or []] for k, n in (nodes or {}).items()}
    except Exception as e:                                                  # noqa: BLE001 — never a raw address
        return {k: f'withheld ({type(e).__name__})' for k in (nodes or {})}
    finally:
        sys.path.pop(0)


def s5_shadow(seconds):
    """S5 with its teardown (B98): whatever way _s5_shadow ends (PASS, FAIL, an early finish(9) = SystemExit, or an
    exception), no shadow derod keeps running and no data clone is left behind."""
    base = Path('/private/tmp') / f'dero-shadow-{TS}'
    live = {}
    try:
        _s5_shadow(seconds, base, live)
    finally:
        removed = shadow_teardown(live.get('nodes'), base)
        if removed:
            event('shadow', 'INFO', teardown_removed=len(removed), kept=str(base) if base.exists() else None)


def _s5_shadow(seconds, base, live):
    """Two shadows at once, each on its own APFS clone, both syncing only from the live node over loopback:
    CONTROL runs the binary the operator is running now, CANDIDATE runs the new one. All three treehashes must
    agree wherever the topoheights do, and anything the candidate logs that the control does not is a regression."""
    event('shadow', 'START', seconds=seconds)
    # the live node keeps ONE connection per remote IP (p2p/connection_pool.go Connection_Add keys the map by
    # Address(c)), so two shadows dialling 127.0.0.1 get one slot between them (diagnostic run 2026-10-21: control 1
    # peer, candidate 0). The candidate dials the live node's LAN address instead — the live node binds 0.0.0.0:11011.
    def _ifaddr(dev):                                     # R35 (B371, HT-03): bounded; a hung ipconfig is "no address"
        try:
            return subprocess.run(['ipconfig', 'getifaddr', dev], capture_output=True, text=True, timeout=30).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            return ''
    lan = _ifaddr('en0') or _ifaddr('en1')
    if not lan:
        event('shadow', 'FAIL', why='no LAN address for the candidate to reach the live node from a distinct IP')
        finish(9)
    try:
        live_ver = (rpc(LIVE_RPC, 'DERO.GetInfo') or {}).get('version')
    except Exception:                                                       # noqa: BLE001
        live_ver = None
    ctl_bin, ctl_why = control_binary(BIN, live_ver, known_suffixes(ROUND_REG))
    event('shadow', 'INFO', control_bin=str(ctl_bin.relative_to(ROOT)), why=ctl_why)
    nodes = {'control': {'bin': ctl_bin, 'rpc': 'http://127.0.0.1:30102/json_rpc', 'ports': (30102, 30100, 31011),
                         'via': '127.0.0.1:11011'},
             'candidate': {'bin': STAGE / 'derod', 'rpc': SHADOW_RPC, 'ports': (40102, 40100, 41011),
                           'via': f'{lan}:11011'}}
    live['nodes'] = nodes                                  # B98: the teardown stops whatever was started
    # NETWORK mode, when the live node is not running (the operator stopped it during Round 15's first run and both
    # shadows lost their only peer): the CONTROL syncs from the public network and becomes the reference; the
    # CANDIDATE syncs only from the control over loopback. It still executes every block itself, so its treehash is
    # independent; the comparison is candidate vs the build that is running in production.
    ref_rpc, mode = LIVE_RPC, 'live'
    try:
        live_up = bool(rpc(LIVE_RPC, 'DERO.GetInfo'))
    except Exception:                                                       # noqa: BLE001
        live_up = False
    if not live_up:
        mode, ref_rpc = 'network', nodes['control']['rpc']
        nodes['control']['via'] = None
        nodes['candidate']['via'] = '127.0.0.1:31011'
        event('shadow', 'INFO', mode='network', why='live RPC not answering: control syncs from the network, '
                                                    'candidate from the control')
    for name, n in nodes.items():
        d = base / name
        (d / 'data').mkdir(parents=True)
        t0 = time.time()
        bad = clone_datadir(d / 'data' / 'mainnet')
        if bad:
            event('shadow', 'FAIL', why=f'APFS clone failed for {name}', err=bad)
            finish(9)
        try:
            live_h = (rpc(LIVE_RPC, 'DERO.GetInfo') or {}).get('topoheight')
        except Exception:                                                   # noqa: BLE001
            live_h = None                                  # network mode: the live node is not running
        event('shadow', 'INFO', node=name, cloned_in_s=round(time.time() - t0, 1), at_live_height=live_h)
        exe = d / 'derod'                                  # its log file lands next to it: <exe>.log
        shutil.copy2(n['bin'], exe)
        r, g, p = n['ports']
        n['cmd'] = [str(exe), f'--data-dir={d / "data"}', f'--rpc-bind=127.0.0.1:{r}', f'--getwork-bind=127.0.0.1:{g}',
                    f'--p2p-bind=127.0.0.1:{p}', f'--node-tag=shadow-{name}',
                    # peers deduplicate by IP and the live node already holds every reachable peer from this
                    # host, so a second node here gets none (first run: 0 peers). Sync from the live node over
                    # loopback; each shadow still executes every block itself, so its treehash is independent.
                    *([f'--add-exclusive-node={n["via"]}'] if n['via'] else [])]
        n['proc'] = subprocess.Popen(n['cmd'], cwd=str(d), stdin=subprocess.PIPE,
                                     stdout=open(d / 'console.txt', 'w'), stderr=subprocess.STDOUT)
        n['dir'] = d
    def start(name, n):
        n['proc'] = subprocess.Popen(n['cmd'], cwd=str(n['dir']), stdin=subprocess.PIPE,
                                     stdout=open(n['dir'] / 'console.txt', 'w'), stderr=subprocess.STDOUT)

    def stop(n):
        try:
            n['proc'].stdin.write(b'exit\n')
            n['proc'].stdin.flush()
            n['proc'].wait(timeout=60)
        except Exception:                                                   # noqa: BLE001
            n['proc'].kill()

    # warm-up: a clone that still caught a ragged edge answers GetInfo with a recovered panic; re-clone it once
    for name, n in nodes.items():
        for attempt in (1, 2):
            healthy = False
            for _ in range(12):
                time.sleep(5)
                try:
                    if rpc(n['rpc'], 'DERO.GetInfo'):
                        healthy = True
                        break
                except Exception:                                           # noqa: BLE001
                    pass
            if healthy:
                event('shadow', 'INFO', node=name, warmup='GetInfo healthy', attempt=attempt)
                break
            event('shadow', 'INFO', node=name, warmup='GetInfo not healthy after 60 s; re-cloning',
                  detail=str(LAST_RPC_ERROR.get(n['rpc'], ''))[:160], attempt=attempt)
            stop(n)
            if attempt == 2:
                event('shadow', 'FAIL', why=f'{name}: clone unhealthy twice', detail=str(LAST_RPC_ERROR.get(n['rpc'], ''))[:300])
                finish(9)
            shutil.rmtree(n['dir'] / 'data', ignore_errors=True)
            bad = clone_datadir(n['dir'] / 'data' / 'mainnet')
            if bad:
                event('shadow', 'FAIL', why=f're-clone failed for {name}', err=bad)
                finish(9)
            start(name, n)

    samples, compared, mism = [], 0, []
    per_node = {k: 0 for k in nodes}
    probes = None
    deadline = time.time() + seconds
    try:
        while time.time() < deadline:
            time.sleep(10)
            for name, n in nodes.items():
                if n['proc'].poll() is not None:
                    event('shadow', 'FAIL', why=f'{name} derod exited with {n["proc"].returncode}',
                          console=(n['dir'] / 'console.txt').read_text(errors='replace')[-600:])
                    finish(9)
            # each node is sampled on its own: a node that fails to answer must not hide the other's comparison
            # (2026-10-21: a broken candidate made every sample skip, and the control's comparisons were lost)
            try:
                L = rpc(ref_rpc, 'DERO.GetInfo')
            except Exception as e:                                          # noqa: BLE001
                L = None
            if not L:
                samples.append({'t': now(), 'error': f'reference ({mode}) did not answer'})
                continue
            got, errs = {}, {}
            for k, n in nodes.items():
                try:
                    v = rpc(n['rpc'], 'DERO.GetInfo')
                except Exception as e:                                      # noqa: BLE001
                    v, LAST_RPC_ERROR[n['rpc']] = None, str(e)
                if v:
                    got[k] = v
                else:
                    errs[k] = str(LAST_RPC_ERROR.get(n['rpc'], ''))[:200]
            rec = {'t': now(), 'live': [L['topoheight'], L['treehash']], **({'errors': errs} if errs else {}),
                   **{k: [v['topoheight'], v['treehash'], v['outgoing_connections_count']] for k, v in got.items()}}
            for k, v in got.items():
                if mode == 'network' and k == 'control':      # the control IS the reference in network mode
                    continue
                if v['topoheight'] == L['topoheight']:
                    compared += 1
                    per_node[k] += 1
                    if v['treehash'] != L['treehash']:
                        mism.append({'node': k, **rec})
            kk = min([L['topoheight']] + [v['topoheight'] for v in got.values()]) - 3
            try:
                hl = rpc(ref_rpc, 'DERO.GetBlockHeaderByTopoHeight', {'topoheight': kk})['block_header']['hash']
                hs = {k: rpc(nodes[k]['rpc'], 'DERO.GetBlockHeaderByTopoHeight', {'topoheight': kk})['block_header']['hash']
                      for k in got}
                rec['block'] = [kk, all(h == hl for h in hs.values())]
                if not rec['block'][1]:
                    mism.append(rec)
            except Exception:                                               # noqa: BLE001
                pass
            samples.append(rec)
            if len(samples) == 12 and probes is None:     # two minutes in: both shadows have settled
                probes = feature_probes(nodes)
                event('shadow', 'INFO', probes=probes)
            if len(samples) % 6 == 0:
                event('shadow', 'INFO', live=rec['live'][0], control=rec.get('control', ['-'])[0],
                      candidate=rec.get('candidate', ['-'])[0], per_node=dict(per_node), mismatches=len(mism),
                      **({'errors': errs} if errs else {}))
        if probes is None:                                # a short run: probe before the nodes are stopped
            probes = feature_probes(nodes)
            event('shadow', 'INFO', probes=probes)
    finally:
        for name, n in nodes.items():
            try:
                n['proc'].stdin.write(b'exit\n')
                n['proc'].stdin.flush()
                n['proc'].wait(timeout=60)
            except Exception:                                               # noqa: BLE001
                n['proc'].send_signal(signal.SIGINT)
                try:
                    n['proc'].wait(timeout=30)
                except Exception:                                           # noqa: BLE001
                    n['proc'].kill()
    cen = {k: _census(n['dir'] / 'derod.log') for k, n in nodes.items()}
    # a regression is a class the candidate logs that the control does not
    # (V(1) INFO lines are written as level DEBUG by zap; only ERROR/WARN classes can be regressions)
    regress = {k: v for k, v in cen['candidate']['census'].items()
               if k not in cen['control']['census'] and k.startswith(('ERROR', 'WARN'))}
    caught_up = [x for x in samples[-6:] if 'candidate' in x and abs(x['candidate'][0] - x['live'][0]) <= 2]
    (HARNESS / f'runtime/shadow_{TS}.json').write_text(json.dumps(
        {'captured': now(), 'mode': mode, 'cmds': record_cmds(nodes), 'seconds': seconds,
         'treehash_compared': compared, 'mismatches': mism, 'census': cen, 'regressions': regress,
         'samples': samples}, indent=1))
    # every node must have been compared on its own: a stuck candidate cannot pass on the control's comparisons
    need = ['candidate'] if mode == 'network' else list(per_node)
    ok = all(per_node[k] >= 6 for k in need) and not mism and caught_up and not regress and \
        cen['candidate']['other_panics'] == 0 and bool(probes and probes.get('candidate_ok'))
    if ok:
        shutil.rmtree(base, ignore_errors=True)
    else:
        # keep the evidence: the first failed run deleted both shadows' logs and the stacks with them
        for k, n in nodes.items():
            first = next((l for l in (n['dir'] / 'derod.log').read_text(errors='replace').splitlines()
                          if '"Recovered' in l), '') if (n['dir'] / 'derod.log').exists() else ''
            cen[k]['first_recovered'] = first[:3000]
        (HARNESS / f'runtime/shadow_{TS}.json').write_text(json.dumps(
            {'captured': now(), 'cmds': record_cmds(nodes), 'kept': str(base),
             'kept_note': 'logs only: the teardown removes the data clones and binaries (B98)',
             'treehash_compared': compared, 'mismatches': mism, 'census': cen, 'regressions': regress,
             'samples': samples}, indent=1))
    if not ok:
        event('shadow', 'FAIL', per_node=per_node, probes=probes, treehash_compared=compared, mismatches=len(mism), caught_up=bool(caught_up),
              regressions=regress, census=cen)
        finish(9)
    blocks_ok = sum(1 for x in samples if x.get('block', [0, False])[1])
    event('shadow', 'PASS', mode=mode, per_node=per_node, probes=probes, treehash_compared=compared, blocks_compared=blocks_ok, mismatches=0,
          clone_artifacts={k: v['clone_artifacts'] for k, v in cen.items()},
          candidate_census=cen['candidate']['census'], regressions=0, record=f'harness/runtime/shadow_{TS}.json')


# R21: the paths this pipeline itself writes before S4 builds (event logs, gomut/shadow records, PIPELINE_LAST). Go
# stamps vcs.modified=true for ANY uncommitted or untracked file, so without this the F7 gate refused every pipeline build.
PIPELINE_OUTPUT_PREFIXES = ('harness/loop/', 'harness/runtime/')


def _gitporcelain():
    """r35 (B394): kit/gitporcelain.py, the harness's one `git status --porcelain` parser (go_mutate reads it too)."""
    if not hasattr(_gitporcelain, 'mod'):
        spec = importlib.util.spec_from_file_location(f'gitporcelain_for_pipeline_{id(HARNESS)}', HARNESS / 'kit/gitporcelain.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _gitporcelain.mod = m
    return _gitporcelain.mod


def porcelain_paths(out):
    """`git status --porcelain [-z]` text -> the paths it names, rename/copy SOURCES included. Pure. r35 (B394): the
    shared kit/gitporcelain parser; the old line parser kept only the target of 'R  old -> new', so a source renamed
    into a pipeline output path read as 'only pipeline outputs are dirty', and C-quoted names stayed escaped."""
    return _gitporcelain().paths(out)


def build_provenance(version_m, head, dirty_paths=None):
    """r21 merge (F7): (ok, why) for one binary's `go version -m` output. The live r20 binaries said
    vcs.revision=e1bae2c vcs.modified=true while HEAD was 3ed6e8f: what ran was not any commit. An installed build must
    come from a committed tree whose revision is HEAD. dirty_paths (S4's `git status` at build time) may excuse
    vcs.modified=true only when every dirty path is this pipeline's own output. Pure, so the KAT can feed it text."""
    rev = re.search(r'^\s*build\s+vcs\.revision=([0-9a-f]+)\s*$', version_m, re.M)
    mod = re.search(r'^\s*build\s+vcs\.modified=(true|false)\s*$', version_m, re.M)
    if not rev or not mod:
        return False, 'no vcs stamp in the binary (built outside git, or with -buildvcs=false)'
    if mod.group(1) != 'false' and not (dirty_paths is not None and
                                        all(p.startswith(PIPELINE_OUTPUT_PREFIXES) for p in dirty_paths)):
        return False, f'built from a modified tree (vcs.revision={rev.group(1)[:7]}, vcs.modified=true): commit first'
    if not head or not rev.group(1).startswith(head) and not head.startswith(rev.group(1)):
        return False, f'built from {rev.group(1)[:7]}, but HEAD is {head[:7] if head else None}'
    return True, None


def known_suffixes(reg):
    """every version_suffix the registry names (not 'pending'). Pure."""
    return {r.get('version_suffix') for r in (reg or {}).get('rounds', []) if isinstance(r, dict)
            and r.get('version_suffix') not in (None, PENDING)}


def backup_tag(blob, known):
    """the +suffix of the version string inside a Go binary, for the backup name. r25 (pipeline run 3): Go packs string
    literals without a terminator, so the r23c pattern `\\.r\\d+[a-z]?` read the first letter of the NEXT literal: the r24
    binaries were backed up as derod.22102026.r24i-backup ('invalid human-readable part') and dero-miner...r24p-backup.
    A trailing letter is kept only when the registry names that suffix (r23b, r23c); otherwise it is the next literal.
    Pure (KAT test_install_tag_r25.py)."""
    m = re.search(rb'STARGATE\+(\d{8}(?:\.r\d+)?)([a-z]?)', blob)
    if not m:
        return 'unknown'
    tag, letter = m.group(1).decode(), m.group(2).decode()
    return tag + letter if letter and tag + letter in known else tag


def control_binary(bin_dir, live_version, known):
    """(path, why) of the CONTROL shadow's derod: the build the live node runs. r25 (pipeline run 7,
    pipeline_20261103T165745): the control was always bin/derod, but after an install bin/derod is the NEW build while the
    live node still runs the old inode, so a later --no-install run compared r25 with r25 and the new-method probe
    (control must answer 'no such method') failed. Now: bin/derod when its tag is the live node's; else the backup named
    by the live tag (bin/derod.<tag>-backup); else bin/derod, said so. Pure on the files (KAT test_install_tag_r25.py IT3)."""
    cur = Path(bin_dir) / 'derod'
    m = re.search(r'STARGATE\+(\d{8}(?:\.r\d+[a-z]?)?)$', (live_version or '').strip())
    if not m:
        return cur, 'live version unknown: bin/derod'
    want = m.group(1)
    have = backup_tag(cur.read_bytes(), known | {want}) if cur.exists() else None
    if have == want:
        return cur, f'bin/derod is the live build {want}'
    bak = Path(bin_dir) / f'derod.{want}-backup'
    if bak.exists():
        return bak, f'bin/derod is {have}; the live node runs {want}: its backup'
    return cur, f'bin/derod is {have}; no backup of the live build {want}'


def s6_install():
    event('install', 'START')
    rc, head, _ = sh(['git', 'rev-parse', 'HEAD'], timeout=60)
    prov = {}
    for name in BINARIES:
        _, vm, ve = sh(['go', 'version', '-m', str(STAGE / name)], timeout=60)
        prov[name] = build_provenance(vm + ve, head.strip(), BUILD_DIRTY)
    if not all(ok for ok, _ in prov.values()):
        event('install', 'FAIL', why='staged binaries are not a clean build of HEAD (r21 F7)',
              provenance={k: w for k, (ok, w) in prov.items() if not ok})
        finish(11)
    done = {}
    for name in BINARIES:
        cur, new = BIN / name, STAGE / name
        old_tag = backup_tag(cur.read_bytes(), known_suffixes(ROUND_REG)) if cur.exists() else 'none'
        bak = BIN / f'{name}.{old_tag}-backup'           # named by the build it replaces, so every round keeps its own
        # r23c: the tag kept no letter suffix (r23b read as 'r23'), so the r23 backup already existed and r23b was
        # replaced with no copy; the suffix is now part of the tag.
        if cur.exists() and not bak.exists():
            shutil.copy2(cur, bak)
        os.replace(new, cur)                               # atomic rename; a running process keeps the old inode
        done[name] = {'installed': str(cur.relative_to(ROOT)), 'backup': str(bak.relative_to(ROOT))}
    rc, out, err = sh([str(BIN / 'derod'), '--version'], timeout=60)
    event('install', 'PASS', binaries=done, derod_version=(out + err).strip().splitlines()[-1:] if (out + err).strip() else '')


# R21: the intel steps whose ALERT exit the gates judge. Before R21 ANY non-zero exit of these was waved through, so a
# crash (rc 1) or 'no miner log' (rc 2, nothing written) left the PREVIOUS snapshot in place and G14/G17/G18 judged
# that one (< 24 h old) as if it were this run's. Now: only the listed codes pass, and the step must have written a
# NEW snapshot. run_gates exits 3 when a gate fails; the gate rows are then judged below.
JUDGED = {'datadir_intel': ((0, 6), 'datadir_*.json'), 'miner_intel': ((0, 7), 'minerintel_*.json'),
          'miner_runs': ((0,), 'minerruns_*.json'),                # R23: exit 0 AND a new snapshot (G21 judges it)
          'metrics_intel': ((0, 2, 7), 'metrics_*.json'), 'run_gates': ((0, 3), None),
          # r24: exit 5 = an OBSERVED detector (a rule violation seen on the chain, e.g. v2-remnant peers): the capture is
          # still valid evidence and G26 judges it; any other code, or no new capture text, fails the step
          'consensus_intel': ((0, 5), 'consensus_capture_*.txt'),
          'peer_intel': ((0,), 'peer_capture_*.jsonl'),          # r24: exit 0 AND a new pseudonymised capture (G27)
          # r25 (rpcrobust): the standing derod error census (rft §6 step 1a); exit 5 = a node-bug kind in the run is a
          # valid census (G15 judges the ERRORs); any other code, or no new snapshot, fails the step
          'error_census': ((0, 5), 'error_census_*.json'),
          # r25 (§0.9 rule 3): exit 5 = a §0.9 rule-2 tooling target is violated; the record is still valid input for
          # area `tooling` (area_intel turns the regressions into proposals); any other code or no new record fails
          'tooling_intel': ((0, 5), 'tooling_*.json'),
          # r25 (forensics): exit 0 AND a new record; a FAIL (5 / 9) fails the step
          's7_replay': ((0,), 'forensics_s7_replay.json'),
          'facts': ((0,), 'forensics_intel.json'),
          # r34 WS1 (step G): exit 0 coherent or 6 sound-but-PENDING, AND a rewritten record; 4 (a check FAILED or a
          # private value) or 3 fails the step
          'gt_coherence': ((0, 6), 'gt_objectives_mainnet.json'),
          # R35 B372 (HT-10): exit 5 = drift left after the sync (a file refused by the scrub): tooling_intel records
          # it and the regen gate judges it; 3 (the sync tool failed) or any other code fails the step
          'mirrorsync': ((0, 5), None)}


def judged_step(step, rc, before, after):
    """(ok, why) for one S7 step: `before`/`after` are the (name, mtime) of the snapshots matching its pattern before
    and after it ran (a rewrite within the same second still counts as new). A step outside JUDGED must exit 0. Pure, so the KAT can feed it the r20 failure shapes."""
    # r24 (integration): match the step's SCRIPT name, not a substring: 'harness/kat/test_consensus_intel_r24.py'
    # contains 'consensus_intel' and was judged as the intel step (pipeline_20261102T214848 FAIL)
    key = next((k for k in JUDGED if Path(str(step).split()[0]).stem == k), None)
    if key is None:
        return rc == 0, None if rc == 0 else f'exit {rc}'
    codes, pat = JUDGED[key]
    if rc not in codes:
        return False, f'{key} exited {rc} (allowed {codes}): it crashed or found nothing, and the gates would judge an old snapshot'
    if pat and not (set(after) - set(before)):
        return False, f'{key} exited {rc} but wrote no new {pat}: the gates would judge an old snapshot'
    return True, None


# r26 B101: the miner-side S7 steps and the input file each one needs. A clean clone (or a box whose miner never ran
# since the pause) has no bin/: miner_intel and miner_runs exit 2 ('no miner log' / 'no ledger') and S7 FAILED, so
# `--project-only` could not pass on a fresh checkout while the miner track is PAUSED (rft §0.3; G17/G18/G21 report
# PAUSED anyway). Only while the track is paused AND the input is absent is the step skipped (with the
# reason, event INFO skipped=...); an active track, or a present log, runs and is judged exactly as before.
MINER_STEP_INPUTS = {'miner_intel': 'bin/dero-miner.log', 'miner_runs': 'bin/dero-miner.runs.jsonl',
                     'payout_ledger': 'bin/dero-miner.runs.jsonl', 'hashrate_objective': 'bin/dero-miner.runs.jsonl'}  # r30


def paused_skip(step, track, root):
    """the reason to skip one S7 step, or None to run it. Pure apart from one exists()."""
    key = Path(str(step).split()[0]).stem
    need = MINER_STEP_INPUTS.get(key)
    if need is None or track != 'paused' or (Path(root) / need).exists():
        return None
    return f'{key}: miner track paused and {need} absent (rft §0.3): skipped, its gates report PAUSED'


# ── R36 B370 / GT-B111 / GT-B109 (lane L4) begin: the S7 KAT block ──
# The KAT block was 6,476 s of the 7,363 s project stage (pipeline_20261127T015925: 278 KAT files one at a time).
#   pool  (GT-B111) the TREE-PURE KATs of the newest harness/runtime/kat_readsets_<ts>.json (kit/katrace.py: traced
#         rc 0, no write in the tree, no read of a file another KAT writes) run in a bounded pool of at most
#         S7_POOL_MAX, longest budget first; every other KAT, and every KAT without a trace, runs alone after the pool in
#         sorted order (as before). No readsets file: all serial, the pre-R36 loop. DERO_S7_JOBS=1: serial.
#   skip  (GT-B109 / B370; opt-in --s7-skip) a KAT whose whole input is known (katrace.skip_digest: pure, no
#         subprocess, no non-repo read) and whose input digest equals a PASS cached within 24 h (S3k or an earlier S7:
#         harness/runtime/kat_pass_cache.json) is booked as an INFO event with rc 0, its cached last line and
#         skipped='cached PASS ...' naming the run; a certifying round-close run never passes --s7-skip.
# The events are the loop's own (step, rc, last, secs), so stepbudget, kat_file_fields and the gates read them unchanged.
S7_KATS_MARK = '__s7_kat_block__'
S7_POOL_MAX = 4
S7_SKIP = [False]


def _katrace():
    try:
        spec = importlib.util.spec_from_file_location(f'katrace_for_pipeline_{id(HARNESS)}', HARNESS / 'kit/katrace.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    except (OSError, ImportError, SyntaxError):
        return None


def s7_kat_plan(names, traces, census, env=None):
    """(pool, serial, jobs) of the S7 KAT block. Pure but for kat_jobs' preflight (only when a pool exists)."""
    env = os.environ if env is None else env
    KT = _katrace()
    if KT is None or not traces:
        return [], list(names), 1
    pool, serial = KT.pool_plan(list(names), traces)
    v = str(env.get('DERO_S7_JOBS') or '').strip()
    jobs = 1 if not pool else min(S7_POOL_MAX, max(1, int(v)) if v.isdigit() else kat_jobs(census, env))
    if jobs <= 1:
        return [], list(names), 1
    return pool, serial, jobs


def s7_kat_block(kat_steps, budgets, hk, cf, census):
    KT = _katrace()
    rs = KT.newest_readsets(ROOT) if KT else None
    try:
        traces = KT.load_readsets(rs) if rs else {}
    except (OSError, ValueError):
        traces = {}
    by_name = {Path(st[1]).name: st for st in kat_steps}
    pool, serial, jobs = s7_kat_plan(list(by_name), traces, census)
    skip_on = bool(S7_SKIP[0]) and KT is not None and str(os.environ.get('DERO_S7_ALL') or '') != '1'
    cache = KT.cache_load(ROOT) if skip_on else {}
    event('project', 'INFO', s7_kats={'kats': len(by_name), 'pool': len(pool), 'serial': len(serial), 'jobs': jobs,
                                      'readsets': rs.name if rs else None, 'skip': skip_on})

    def one(p):
        st = by_name[p.name]
        dig = KT.skip_digest(st[1], traces.get(p.name), ROOT) if skip_on else None
        hit = KT.cache_hit(cache, p.name, dig) if skip_on else None
        if hit:
            return st, None, hit, dig
        limit = step_timeout(' '.join(st[1:3]), budgets, hk, cf)
        t0 = time.monotonic()
        rc, out, err, hung = run_step(st, limit, sh, hk)
        return st, (rc, out, err, hung, round(time.monotonic() - t0, 1)), None, dig

    items = [ROOT / by_name[n][1] for n in pool] + [ROOT / by_name[n][1] for n in serial]
    weight = lambda q: step_timeout(str(q.relative_to(ROOT)), budgets, hk)
    for st, res, hit, dig in kat_pool(items, one, jobs, lambda: False, set(serial), weight):
        step = ' '.join(st[1:3])
        if hit:
            event('project', 'INFO', step=step, rc=0, last=hit.get('last') or [], secs=0.0,
                  skipped=f"cached PASS: input digest unchanged since {hit.get('run')}", cached_from=hit.get('run'))
            continue
        rc, out, err, hung, secs = res
        if hung:
            s7_failed(step, why='HUNG' if hung.pop('bound', 'HUNG') == 'HUNG' else 'RSS', secs=secs, **hung)
            continue
        last = (out + err).strip().splitlines()[-1:] if (out + err).strip() else []
        event('project', 'INFO', step=step, rc=rc, last=last, secs=secs)
        if skip_on:
            KT.cache_put(cache, Path(st[1]).name, dig, rc, f'pipeline-{TS} S7', last)
        if rc != 0:
            s7_failed(step, why=f'exit {rc}', tail=(out + err)[-800:])
        ext = fence_check('project', step)
        if ext:
            s7_failed(step, why='external_write', files=ext[:20])
    if skip_on:
        try:
            KT.cache_write(cache, ROOT)
        except OSError as e:
            event('project', 'INFO', kat_cache_unwritten=f'{type(e).__name__}: {e}')
# ── R36 B370 / GT-B111 / GT-B109 end ──


def s7_project():
    event('project', 'START')
    steps = [[sys.executable, 'harness/intel/log_intel.py', '--json-only'],
             [sys.executable, 'harness/intel/error_census.py', '--json-only'],   # r25: ERROR/WARNING kinds by class
             [sys.executable, 'harness/intel/datadir_intel.py'],
             [sys.executable, 'harness/intel/miner_intel.py', '--json-only'],
             [sys.executable, 'harness/intel/run_ledger.py'],          # R21: after miner_intel (it backfills from its snapshots)
             # R22: the miner's OWN run ledger, validated (L1-L8) and joined with derod and the chain; exit 6 = a check failed
             [sys.executable, 'harness/intel/miner_runs.py'],
             # r30 (miner track active; B238 PO10, B235 G34, B236): the daily DERO/day KPI (payout_daily.jsonl, read by
             # the area_intel miner card), the hashrate-objective record (G34 reads the log itself), and the quiet-window
             # plan (a broken step table stops here, not in the user's window)
             [sys.executable, 'harness/intel/payout_ledger.py'],
             [sys.executable, 'harness/intel/hashrate_objective.py', '--write'],
             [sys.executable, 'harness/pipeline/quiet_window.py', 'plan', '--json'],
             [sys.executable, 'harness/intel/metrics_intel.py', '--json-only'],
             [sys.executable, 'harness/intel/consensus_intel.py', '--json-only'],   # r24: chain-consensus observatory (G26), before area_intel reads it
             # r24 (consensus-network): the pseudonymised network-peer observatory (G27); before area_intel, whose
             # 'peers' area reads harness/runtime/peer_intel.json
             [sys.executable, 'harness/intel/peer_intel.py', '--live'],
             # R35 B372 (HT-10): the memory mirror is synced BEFORE tooling_intel measures mirror_drift: the sync ran only
             # in regen_round's pre steps, after S7, so the run's own tooling record always carried a drift the same
             # run then cured (tooling_20261123T222834: mirror_drift 3; commit e1547acc 'drift 0')
             [sys.executable, 'harness/kit/mirrorsync.py', '--sync'],
             [sys.executable, 'harness/intel/tooling_intel.py', '--scrub-control'],   # r25: area tooling (§0.9), before area_intel
             # r30 (B252, §0.10 pause/resume): the round's due-actions ledger (round_state/<round>_DUE.json) is well-formed and
             # every HANDOFF.md of the round is checked (handoff.py; WARN only); a malformed DUE item exits 4
             [sys.executable, 'harness/intel/round_pause.py', 'check'],
             # r25 (rft §0.8.8, B84): every forensic dataset version re-verified byte for byte, the newest one replayed
             # (full where the tier B store and the archive copy exist, else PARTIAL and labelled; never the G28 record),
             # then its facts written for area `forensics` (before area_intel) and gate G30
             [sys.executable, 'harness/forensics/verify_dataset.py', 'forensics'],
             [sys.executable, 'harness/forensics/s7_replay.py'],
             # r30 (rft §8 S0; B209 B210 B203 B111): the four S0 records re-derived from their pinned inputs and compared
             # with the committed harness/runtime/r30_*.json (the checkpoint records SKIPPED and labelled where it is absent)
             [sys.executable, 'harness/forensics/s0_checkpoint.py', '--check'],
             [sys.executable, 'harness/forensics/facts.py', '--write', 'harness/runtime/forensics_intel.json'],
             # r31 dimension 0 (rft §0.12 D-20, §7 B280-B285, B287): the area detectors scan the tree (static, no RPC)
             # and write harness/runtime/detector_<name>.json right before area_intel turns each finding into a proposal
             # r32 (before the detectors: test_detectors_r31 DA4 keeps detectors right before area_intel)
             # r32 (dero-game-theory-rft §0.2, gate G35): the zero-touch game-theory pipeline re-proves the research
             # dossier, the DVM discovery facts, the contracts, their DVM tests and the econsim checks, and re-derives
             # playbooks/params_r32.json; the sim-chain playbook run (--sim) is a separate harness-tracked job
             [sys.executable, 'harness/gametheory/gt_pipeline.py'],
             [sys.executable, 'harness/intel/detectors.py', '--all'],
             [sys.executable, 'harness/intel/area_intel.py', '--live'],   # r24: per-area scorecards + proposals (G23)
             # r33 (project-only pipeline_20261118T071831, GP0 STALE): gt_pipeline just rewrote gt_sizing_last.json
             # from the live earn log, and test_gt_page_r33 (in the KAT files below) checks the page against it, so
             # re-render the game-theory page here, before the KATs (the later render + --check still runs)
             # r34 (GT-B38): the read-only snapshot of the game wallets, mining and contracts the page's status section shows
             [sys.executable, 'harness/gametheory/gt_status.py'],
             # r34 (GT-B63, D-GT-45): the outside accounts in our contracts, read-only; the page's External players section
             [sys.executable, 'harness/gametheory/gt_external.py'],
             # r34 (GT-B65, D-GT-46): the joiner-facing card of every live contract (reads the external labels above)
             [sys.executable, 'harness/gametheory/gt_contracts.py'],
             # r34 integration (child rft D-GT-49..56): the WS2-WS5 records, read-only, before step G reads them.
             # WS2 OMV (K1) + claim gate + watcher / sponsor / R8 records (the OMV rebuild needs the node: --check here)
             [sys.executable, 'harness/gametheory/miner_value.py', '--check'],
             [sys.executable, 'harness/kit/omvgate.py'],
             # r34 GT-B19 / GT-B26: the announcement draft and the gt_beacon content regenerated from the records above
             # (OR-4 ranges, OR-5 no forward word, OR-8 only k >= 5 aggregates, claim gate; exit 3 a rule fails)
             [sys.executable, 'harness/gametheory/gt_announce.py'],
             # r34 GT-B69: the sponsor budget is a template or a valid user declaration (exit 3 otherwise)
             [sys.executable, 'playbooks/gt_sponsor.py', '--check-budget'],
             # WS3 audit integrity: C1 verdicts answered, costly identity, clusters, sentinel responses (V1..V5)
             [sys.executable, 'harness/kit/audit_security_gate.py'],
             # R35 GT-B128/B129/B130 B368 (wave-1 verifier note: G39 went stale between rounds): node2_check --write every
             # round (the series G39 reads), then the two-node round record (consensus + live_window compares, peer
             # overlap, diversity vector, bootstrap provenance per node); read-only RPC on 10102 / 20102. The KIT check
             # then fails a round without them or without this round's positive-control record (GT-B133)
             [sys.executable, 'harness/gametheory/twonode_round.py', 's7'],
             [sys.executable, 'harness/kit/twonode_gate.py'],
             # R36 GT-B105 (D-GT-98): node 3 (stock upstream build, RPC 50102) against node 1 every round: node2_check --role
             # node3 --write (A1..A9) and the two-node round (consensus / bootstrap tree, peer overlap, diversity); read-only
             [sys.executable, 'harness/gametheory/twonode_round.py', 's7', '--role', 'node3'],
             # R36 GT-B156 (D-GT-96): the live emission-auditor read FAIL-CLOSED per GT epoch (disclosure_s7: no reading,
             # a failed cross-check or a round GT record outside the audited segment exit 3), then the observatory's
             # cadence gate G26k (>= 2 consecutive in-round tip captures <= 12 h apart, 0-gap union; exit 3)
             [sys.executable, 'harness/intel/disclosure_s7.py'],
             [sys.executable, 'harness/intel/consensus_cadence.py', 'gate'],
             # WS4 supply / lock ledger from the committed records (no RPC), its summary on the status record, the
             # realized boost transfer of every committed epoch audit, then the ledger's own identities
             [sys.executable, 'harness/gametheory/supply_lock.py', '--from-records'],
             [sys.executable, 'harness/gametheory/gt_status.py', '--attach-supply-lock'],
             [sys.executable, 'harness/gametheory/pool_audit.py', '--records'],
             [sys.executable, 'harness/gametheory/supply_lock.py', '--check'],
             # WS5 gt_pool v4: the pre-flight / lock-exercise records, and the inputs v4 needs (lock gates, S, surplus)
             [sys.executable, 'harness/gametheory/pool_v4.py', '--check'],
             [sys.executable, 'harness/gametheory/pool_v4.py', '--integration'],
             # the KPI / proof fields gt_coherence reads, derived from those records (K1..K4, R6/R7/R2 ok fields)
             [sys.executable, 'harness/gametheory/coherence_feeds.py', '--attach'],
             # r34 WS1 (child rft §6 step G, gate G37): the objective-coherence record the page's #objectives renders
             # (exit 6 = sound but a proof is UNMEASURED / PENDING: a valid record; G37 in run_gates judges it)
             [sys.executable, 'harness/gametheory/gt_coherence.py', '--write'],
             [sys.executable, 'artifacts/src/gen_gametheory.py']]
    # the stand-alone KAT files (harness/kat/test_*.py): before R19 test_guard_build_inputs.py existed but no stage ran it
    # r33 (project-only pipeline_20261118T080213, SA1/SA8): test_src_arch_page_r33 checks dero-src-arch.html against the
    # live area scorecard and the consensus/peer captures, which this stage rewrites above, while the page is rebuilt
    # only below (gen_deroarch build after the miners): it runs after that build (AFTER_BUILD_KATS), not in the glob
    kat_steps = [[sys.executable, str(p.relative_to(ROOT))] for p in sorted((HARNESS / 'kat').glob('test_*.py'))
                 if p.name not in AFTER_BUILD_KATS]
    steps += [[sys.executable, S7_KATS_MARK]]          # R36 B370 / GT-B111 / GT-B109: the KAT block (s7_kat_block)
    steps += [[sys.executable, 'harness/prep_corpus.py']]
    steps += [[sys.executable, f'harness/miners/mine_{m}.py'] for m in
              ('inventory', 'consts', 'flows', 'logbridge', 'localdiff', 'evolution', 'findings', 'press', 'forensics', 'intel', 'areas', 'consensus', 'peers')]   # r23c: evolution (git); r24: consensus observatory rows; r24: peers (mine_peers.py)
    steps += [[sys.executable, 'harness/miners/mine_runtime.py', '--capture'],
              [sys.executable, 'harness/miners/mine_triage.py', '--capture'],
              [sys.executable, 'harness/miners/mine_coverage.py'],         # last: it reads every other raw file
              [sys.executable, 'harness/gen_deroarch.py', 'build'],
              [sys.executable, 'harness/kit/retrofit.py', 'apply', 'harness/model/evidence/release151-migration-report.json'],
              [sys.executable, 'harness/kat/verify_deroarch.py', '--mutations']]
    steps += [[sys.executable, f'harness/kat/{k}'] for k in AFTER_BUILD_KATS]
    # r24: the current round's ledger page renders the Areas and Disclosure-track sections from area_intel.json and the
    # track at render time, and this S7 rewrote area_intel.json (step 1): re-render it BEFORE run_gates, so G25 and the
    # coherence step compare it with the scorecard of THIS run (found by G25: ledger 'docs WATCH' vs scorecard 'docs OK';
    # re-rendering after run_gates still failed G25, which runs inside run_gates).
    # r28d: a sub-round (r28d, like r23b/r23c) has no ledger page of its own and re-renders its parent's page (dero-r1-r28.html)
    _lm = re.fullmatch(r'r(\d+)[a-z]?', str(CUR_ROUND.get('id') or ''))
    # R36 B401: also when gen_ledger.py supports the round (its LAST_CHOICES, read as text, as regen_round.ledger_supports
    # does) but the page does not exist yet: it is created here instead of being skipped every run
    try:
        _lc = re.search(r'^LAST_CHOICES = \(([0-9, ]+)\)', (ROOT / 'artifacts/src/gen_ledger.py').read_text(), re.M)
    except OSError:
        _lc = None
    _supp = bool(_lm and _lc) and int(_lm.group(1)) in {int(x) for x in _lc.group(1).replace(' ', '').split(',') if x}
    if _lm and ((ROOT / f'artifacts/dero-r1-r{_lm.group(1)}.html').exists() or _supp):
        steps += [[sys.executable, 'artifacts/src/gen_ledger.py', '--last', _lm.group(1), f'artifacts/dero-r1-r{_lm.group(1)}.html']]
    # r30 (B225): the soundness page's generated record blocks must be current before G22 judges the page (exit 3 =
    # stale: run soundpage.py --write-gen, as regen_round does)
    # r34 (child rft GT-B52): the round-open step first: a round whose soundness page does not exist yet gets it from the
    # newest earlier page (a no-op when it exists; until R34 it was created by hand, a8674605)
    steps += [[sys.executable, 'harness/kit/soundpage.py', '--open'],
              [sys.executable, 'harness/kit/soundpage.py', '--check-gen']]
    # r31 prep (user 2026-11-12, rft §2.27): the R28-R30 summary page is current and every figure on it is still on an
    # rft line naming its row (exit 4 an unbacked figure, 3 the page is stale: run artifacts/src/gen_enhancements.py)
    steps += [[sys.executable, 'artifacts/src/gen_enhancements.py', '--check']]
    # r32 (dero-game-theory-rft §0.2): the game-theory page is current against its records (exit 3 stale: run
    # artifacts/src/gen_gametheory.py; 4 a record missing or a path/address would reach the page). r32 pipeline run 4:
    # the page projects LIVE mainnet records (gt_earn_mainnet.json, gt_mainnet_cycle.json) that this pipeline's own
    # steps rewrite while the earn job mines, so --check alone was always STALE; re-render first (the write path runs
    # the same banguard / home-path / address refusals, exit 4), then --check proves the render is deterministic
    steps += [[sys.executable, 'artifacts/src/gen_gametheory.py'],
              [sys.executable, 'artifacts/src/gen_gametheory.py', '--check']]
    steps += [[sys.executable, 'harness/run_gates.py', f'pipeline-{TS}'],
              [sys.executable, 'harness/gen_index.py'],
              # r24: the full cross-artifact coherence check (G25's set plus the index page gen_index just wrote); a
              # drift exits 4 and fails S7 like any other step (record: harness/runtime/coherence_last.json)
              [sys.executable, 'harness/intel/coherence.py', '--record'],
              # r30 (rft §6 step 22a, §7 B205): every file the round's commits add is reached by a registered KAT, a
              # gate, a pipeline step or a generator; an orphan tool, an unregistered KAT or a literal figure in a
              # generator exits 4 (record: harness/runtime/<round>_coherence_audit.txt)
              [sys.executable, 'harness/intel/coherence_audit.py', '--record']]
    _HK = _hangkit()
    _sb = _stepbudget()
    try:
        _budgets = _sb.load(ROOT) if _sb else None
    except (OSError, ValueError):
        _budgets = None
    _census = ab_census()                              # r30 post-close (B252f): one census; the limit scales by it
    _cf = contention_factor(_census)
    event('project', 'INFO', contention_factor=_cf, census={k: _census.get(k) for k in ('ncpu', 'miner_cores', 'foreign_cores', 'node_cores', 'load1')})
    for st in steps:
        skip = paused_skip(st[1], MINER_TRACK[0], ROOT)                    # r26 B101
        if skip:
            event('project', 'INFO', step=' '.join(st[1:3]), skipped=skip)   # INFO: SKIP would overwrite the stage status
            continue
        if st[1] == S7_KATS_MARK:                                          # R36 B370: the KAT block (pool / skip)
            s7_kat_block(kat_steps, _budgets, _HK, _cf, _census)
            continue
        key = next((k for k in JUDGED if Path(st[1]).stem == k), None)   # r24: the script's own name (see judged_step)
        pat = JUDGED[key][1] if key else None
        before = [(p.name, p.stat().st_mtime_ns) for p in (HARNESS / 'runtime').glob(pat)] if pat else []
        t_step = time.monotonic()
        limit = step_timeout(' '.join(st[1:3]), _budgets, _HK, _cf)       # r29: hard limit from STEP_BUDGETS (x r30 _cf)
        rc, out, err, hung = run_step(st, limit, sh, _HK)
        secs = round(time.monotonic() - t_step, 1)                         # r28 (B133): the step's own wall seconds
        if hung:
            s7_failed(' '.join(st[1:3]), why='HUNG' if hung.pop('bound', 'HUNG') == 'HUNG' else 'RSS', secs=secs, **hung)
            continue
        after = [(p.name, p.stat().st_mtime_ns) for p in (HARNESS / 'runtime').glob(pat)] if pat else []
        last = (out + err).strip().splitlines()[-1:] if (out + err).strip() else []
        event('project', 'INFO', step=' '.join(st[1:3]), rc=rc, last=last, secs=secs)
        _peak = (getattr(_HK, 'LAST', None) or {}).get('peak_rss_mb')    # r34 (INF-H13): the step's measured peak
        if _peak:
            event('project', 'INFO', rss_of=' '.join(st[1:3]), peak_rss_mb=_peak)
        ok_step, why = judged_step(st[1], rc, before, after)
        if not ok_step:
            s7_failed(' '.join(st[1:3]), why=why, tail=(out + err)[-800:])
        ext = fence_check('project', ' '.join(st[1:3]))    # r34 (INF-H4)
        if ext:
            s7_failed(' '.join(st[1:3]), why='external_write', files=ext[:20])
    kat = json.loads((HARNESS / 'loop/KAT_LAST.json').read_text())
    gl = [l for l in (HARNESS / 'loop/GATES.md').read_text().splitlines() if f'pipeline-{TS}' in l]
    # r24: a PAUSED row counts only for G17/G18/G21 while the miner track is paused (kit/roundtracks.gate_tally)
    if RT:
        passed, paused, failing = RT.gate_tally(gl, MINER_TRACK[0])
    else:
        passed, paused, failing = sum(1 for l in gl if '| PASS |' in l), 0, [l.split('|')[3].strip() for l in gl if '| PASS |' not in l]
    ok = kat['ok'] == kat['total'] and kat['mut_proved'] == kat['muts'] and passed + paused == len(gl) and not failing and gl
    ok = ok and not S7_FAILS                                              # r34 (INF-H6): every booked failure counts
    if KEEP_GOING[0]:                                                     # r34 (INF-H6): every failed step, named
        event('project', 'INFO', keep_going=True, failed_steps=[f['step'] for f in S7_FAILS], failures=S7_FAILS[:40])
    try:                                                                  # r28 (B133): report-only step budgets
        _ev = [json.loads(l) for l in EVENTS.read_text().splitlines() if l.strip()]
    except (OSError, ValueError):
        _ev = []
    # R35 B372 (HT-05): kats/mutations stay (pages read them) and are named for what they count, verify_deroarch's
    # DK suite; kat_files / kat_mutations count the KAT files of THIS S7, and a tree KAT file it never ran fails the stage
    _kf = kat_file_fields(_ev, [p.name for p in sorted((HARNESS / 'kat').glob('test_*.py'))], _tooling_kpis())
    ok = ok and not _kf['kat_files_missing']
    event('project', 'PASS' if ok else 'FAIL', kats=f"{kat['ok']}/{kat['total']}",
          mutations=f"{kat['mut_proved']}/{kat['muts']}", deroarch_kats=f"{kat['ok']}/{kat['total']}",
          deroarch_mutations=f"{kat['mut_proved']}/{kat['muts']}", **_kf,
          gates=f'{passed}/{len(gl)}' + (f' (+{paused} PAUSED, miner)' if paused else ''),
          failing=failing, over_budget=budget_report(_ev))
    if not ok:
        finish(10)


# ───────────────────────────── r34 (INF-H16): the project-only run closes the regen cycle ─────────────────────────────
# Each S7 rewrites captures the committed pages derive from, so the tree was stale again after every run and the next
# run's pages preflight or KATs failed until a hand-run regen_round --apply + commit: 37 of the 111 commits since
# 2026-11-15 are regen commits, and pipeline_20261115T181154 / _20261118T075301 failed in the pages preflight that way.
# A PASSing project-only run now ends with regen_round --apply (no captures: it never reads the node; it ingests the
# record outbox and syncs the memory mirror first) and a tree check: every dirty path must be a generated output.
# The commit of those outputs is the round's ONE regen commit (the event names it). Exit 15 = the regen failed or a
# source file is dirty. --no-regen skips the stage (recorded).
REGEN_OUTPUT_PREFIXES = PIPELINE_OUTPUT_PREFIXES + ('harness/model/', 'harness/corpus/', 'harness/stamp.json', 'artifacts/',
                                                   'memory-mirror/', '.skills/', 'playbooks/params_r32.json',
                                                   # R34 GT-B125: gt_announce.py (a regen step since R34) rewrites the draft
                                                   # from records; an exact path, the rest of gametheory/ stays source
                                                   'gametheory/ANNOUNCE_DRAFT.md')
REGEN_SOURCE_SUFFIXES = ('.py', '.go', '.bas', '.sh', '.swift', '.metal', '.c', '.h', '.mod', '.sum')
REGEN_SOURCE_DIRS = ('artifacts/src/',)                 # under artifacts/ but source: never a generated output
REGEN_SOURCE_DOCS = ('artifacts/dero-rft.md', 'artifacts/dero-game-theory-rft.md')   # hand-written (no regen step writes them)


def tree_dirt(paths):
    """the dirty paths that are NOT generated outputs: outside REGEN_OUTPUT_PREFIXES, or a source file (by suffix, or
    under artifacts/src/) inside one. Pure."""
    bad = []
    for x in paths:
        out = any(x == q or x.startswith(q) for q in REGEN_OUTPUT_PREFIXES)
        src = x.endswith(REGEN_SOURCE_SUFFIXES) or any(x.startswith(d) for d in REGEN_SOURCE_DIRS) or x in REGEN_SOURCE_DOCS
        if not out or src:
            bad.append(x)
    return sorted(bad)


def s8_regen_close(budgets=None):
    event('regen', 'START')
    HK = _hangkit()
    sb = _stepbudget()
    try:
        budgets = budgets if budgets is not None else (sb.load(ROOT) if sb else None)
    except (OSError, ValueError):
        budgets = None
    limit = step_timeout('harness/pipeline/regen_round.py --apply', budgets, HK)
    t0 = time.monotonic()
    rc, out, err, hung = run_step([sys.executable, '-I', 'harness/pipeline/regen_round.py', '--apply'], limit, sh, HK)
    secs = round(time.monotonic() - t0, 1)
    last = (out + err).strip().splitlines()[-3:] if (out + err).strip() else []
    if hung or rc not in (0, 5):                         # 5 = the area feed is stale: named, not a failure of the regen
        event('regen', 'FAIL', rc=rc, secs=secs, last=last, why=(hung or {}).get('bound') or f'regen_round --apply exit {rc}')
        finish(15)
    st = sh(['git', 'status', '--porcelain', '--untracked-files=all', '-z'], timeout=60)   # r35: -z (B394)
    dirty = porcelain_paths(st[1] or '')
    bad = tree_dirt(dirty)
    if bad:
        event('regen', 'FAIL', secs=secs, why='tree not clean except outputs: commit (or revert) these sources, then re-run',
              paths=bad[:40])
        finish(15)
    event('regen', 'PASS', rc=rc, secs=secs, last=last, outputs=len(dirty),
          commit=f"git add -A -- {' '.join(sorted({q.split('/')[0] + '/' if '/' in q else q for q in dirty}))} && "
                 f"git commit -m '<round>: regen (project-only pipeline-{TS})'" if dirty else 'tree clean: nothing to commit')


def reexec_argv(argv, root, here):
    """r25 (B49): the argv that runs `root`'s own fix_build_verify.py with the same arguments minus --root, or None when
    --root is absent or names this file's repo. Pure."""
    if not root or Path(root).resolve() == Path(here).resolve():
        return None
    rest, skip = [], False
    for x in argv:
        if skip:
            skip = False
            continue
        if x == '--root':
            skip = True
            continue
        if x.startswith('--root='):
            continue
        rest.append(x)
    return [sys.executable, '-I', str(Path(root).resolve() / 'harness/pipeline/fix_build_verify.py'), *rest]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--shadow-seconds', type=int, default=1200)
    ap.add_argument('--no-install', action='store_true')
    ap.add_argument('--project-only', action='store_true', help='only S7: re-project and gate the installed state')
    ap.add_argument('--keep-going', action='store_true', help='r34 (INF-H6; --project-only only): S7 runs every step and '
                    'fails at the end naming every failed step')
    ap.add_argument('--s7-skip', action='store_true', help='R36 (B370 / GT-B109): S7 books a pure KAT whose input digest '
                    'equals a PASS cached within 24 h as a cached PASS instead of re-running it (never on a certifying run)')
    ap.add_argument('--no-regen', action='store_true', help='r34 (INF-H16; --project-only): skip the closing regen_round '
                    '--apply + tree check (recorded SKIP)')
    ap.add_argument('--new-tests-base', default=None,
                    help='S3a: tests added since this revision are re-run -count=3 (r23c: default = harness/round.json '
                         'rounds[current].new_tests_base, else HEAD)')
    ap.add_argument('--benchlock', default=os.environ.get('DERO_BENCHLOCK'),
                    help='machine-wide lock file every bench holds (the one benchlock.py uses); env DERO_BENCHLOCK')
    ap.add_argument('--no-benchlock', action='store_true', help='S4b runs unlocked on purpose (otherwise a missing lock fails it)')
    ap.add_argument('--gpu-bench', action='store_true', help='S4c: bench the staged Swift server against the installed one on the real GPU')
    ap.add_argument('--no-gpu-bench', action='store_true', help='S4c: the Swift server changed but its GPU side is not benched, on purpose')
    ap.add_argument('--gpu-bench-only', action='store_true', help='R23: run S4c alone (implies --gpu-bench): the GPU path end to end')
    ap.add_argument('--miner-bench-only', action='store_true', help='r30 (miner track active, rft §0.3; B236): run S4b '
                    'alone on the already staged bin/.staging/dero-miner (the quiet-window runner, harness/pipeline/quiet_window.py)')
    ap.add_argument('--contended-ok', action='store_true', help='R23: a contended (REFUSED) A/B is recorded and the run goes on')
    ap.add_argument('--soundness-only', action='store_true', help='R23b: S1 + S3s alone (records harness/loop/SOUNDNESS_LAST.json)')
    ap.add_argument('--stage-cache', action='store_true', help='r31 (B252c): reuse an identical earlier PASS of S1 guard '
                    'and S2 format (key: HEAD, work-tree hash incl. untracked, stage argv, Go env subset, go version); off by default')
    ap.add_argument('--root', default=None, help='r25 (B49): run this pipeline in another checkout (its own copy of this '
                                                 'file, cwd = that root), e.g. a dimension clone; default: this file\'s repo')
    a = ap.parse_args()
    if (a.keep_going or a.no_regen) and not a.project_only:
        ap.error('--keep-going and --no-regen need --project-only (a full run that installs stops at its first failure)')
    rx = reexec_argv(sys.argv[1:], a.root, ROOT)
    if rx is not None:                       # r25 (B49): every path here is module-level, so the other root runs its own copy
        if not rx[2:3] or not Path(rx[2]).is_file():
            print(f'fix_build_verify: --root {a.root}: no harness/pipeline/fix_build_verify.py there')
            sys.exit(2)
        sys.exit(subprocess.run(rx, cwd=Path(rx[2]).resolve().parents[2]).returncode)
    global BENCH_LOCK, NEW_TESTS_BASE, NO_BENCHLOCK, GPU_BENCH, CONTENDED_OK
    CONTENDED_OK = a.contended_ok
    STAGE_CACHE[0] = bool(a.stage_cache)
    if a.gpu_bench_only:
        a.gpu_bench = True
    GPU_BENCH = 'run' if a.gpu_bench else ('off' if a.no_gpu_bench else None)
    BENCH_LOCK = a.benchlock
    NO_BENCHLOCK = a.no_benchlock
    NEW_TESTS_BASE, base_src = resolve_new_tests_base(a.new_tests_base, CUR_ROUND)
    EVENTS.parent.mkdir(parents=True, exist_ok=True)
    event('run', 'BEGIN', events=str(EVENTS.relative_to(ROOT)),
          round=CUR_ROUND.get('id') or 'no registry', new_tests_base=NEW_TESTS_BASE, new_tests_base_from=base_src,  # r23c
          miner_track=MINER_TRACK[0], miner_track_why=MINER_TRACK[1],                                            # r24
          **run_head())                                   # R34 GT-B106: the commit this run certifies (restart_cert F3)
    SUMMARY['tracks'] = {'miner': MINER_TRACK[0], 'why': MINER_TRACK[1]}
    fence_begin()                                                       # r34 (INF-H4)
    if ROUND_REG:                                                       # r23c: a broken registry stops the run
        rerr, rwarn = round_problems(ROUND_REG, version_suffix_of((ROOT / 'config/version.go').read_text()),
                                     lambda v: sh(['git', 'rev-parse', '--verify', '-q', f'{v}^{{commit}}'], timeout=60)[0] == 0,
                                     read_run_record)            # R35 B372 (HT-11): pipeline_full judged by its record
        rerr += measured_row_problems(ROUND_REG)       # r34: a measured round owns no open backlog row
        if rerr:
            event('round', 'FAIL', errors=rerr, warnings=rwarn)
            finish(2)
        event('round', 'INFO', warnings=rwarn)
    S7_SKIP[0] = bool(getattr(a, 's7_skip', False))                       # R36 B370 / GT-B109 (recorded in s7_kats)
    if a.project_only:
        SUMMARY['mode'] = 'project-only'
        pages_preflight()                     # r30 post-close (B271a): stale committed pages fail in seconds, not at S7
        records_preflight(project_only=True, regen=not a.no_regen)   # R35 B370 (HT-02)
        KEEP_GOING[0] = bool(a.keep_going)
        s1_guard()
        s7_project()
        if a.no_regen:
            event('regen', 'SKIP', why='--no-regen')
        else:
            s8_regen_close()                  # r34 (INF-H16)
        finish(0)
    if a.soundness_only:
        SUMMARY['mode'] = 'soundness-only'
        s1_guard()
        s3s_soundness()
        finish(0)
    if a.gpu_bench_only:
        SUMMARY['mode'] = 'gpu-bench-only'
        s4c_gpubench()
        finish(0)
    if a.miner_bench_only:                    # r30: S4b re-enabled as its own stage for the quiet window (§0.3 active)
        SUMMARY['mode'] = 'miner-bench-only'
        if not (STAGE / 'dero-miner').is_file():
            event('minerbench', 'FAIL', why=['no staged miner (bin/.staging/dero-miner): the closed loop stages the build first'])
            finish(13)
        s4b_miner()
        finish(0)
    pages_preflight()                         # r30 post-close (B271a)
    records_preflight()                       # R35 B370 (HT-02): committed-record verdicts S7 cannot change
    s1_guard()
    s2_format()
    s3a_flaky()
    s3_test()
    s3s_soundness()
    s3k_kats()
    s3b_mutate()
    s3c_race()
    s4_build()
    s4b_miner()
    s4c_gpubench()
    s5_shadow(a.shadow_seconds)
    if a.no_install:
        event('install', 'SKIP', why='--no-install')
    else:
        s6_install()
    s7_project()
    finish(0)



# r36 close (D-58): tests, owned files of lanes L2..L7 (registered by the coordinator from each lane manifest)
NEW_TESTS['./glue/strictparams/'] = (NEW_TESTS.get('./glue/strictparams/', '') + '|' if NEW_TESTS.get('./glue/strictparams/') else '') + 'TestR36StrictHashTypedFields|TestR36StrictHashExtraStrings|TestR36StrictArgumentDatatypeNamesLetter'   # r36 L2
NEW_TESTS['./cmd/derod/rpc/'] = (NEW_TESTS.get('./cmd/derod/rpc/', '') + '|' if NEW_TESTS.get('./cmd/derod/rpc/') else '') + 'TestR36StrictHashParamsRefused'   # r36 L2
NEW_TESTS['./walletapi/rpcserver/'] = (NEW_TESTS.get('./walletapi/rpcserver/', '') + '|' if NEW_TESTS.get('./walletapi/rpcserver/') else '') + 'TestR36WalletStrictHashParams'   # r36 L2
NEW_TESTS['./walletapi/'] = (NEW_TESTS.get('./walletapi/', '') + '|' if NEW_TESTS.get('./walletapi/') else '') + 'TestR36CtScalarMultEqualsBn256|TestR36CtSharedSecretEqualsCrypto|TestR36CtScalarMultWiredAndScanned|TestR36CtScalarMultTimingSmoke'   # r36 L2
NEW_TESTS['./p2p/'] = (NEW_TESTS.get('./p2p/', '') + '|' if NEW_TESTS.get('./p2p/') else '') + 'TestR36ConnLoggerPseudonym|TestR36NoAddressNamedLoggers|TestR36PowRecheckUnit|TestR36PowLocalRecoveryBlockNotScored|TestR36PowLocalRecoveryMiniblockNotScored|TestR36PowGuardWiredOnSyncPath|TestR36InvChunkBudget|TestR36NotifyINVChunksThrottled|TestR36GreyCounterRunning'   # r36 L2
# R36 L2 B301: cmd/webwallet is js/wasm-only (no host go test); its tests run in harness/kat/test_webwallet_wasm_r36.py, never as NEW_TESTS (pipeline_20261128T165723 flaky stage: 'build constraints exclude all Go files')
NEW_TESTS['./blockchain/'] = (NEW_TESTS.get('./blockchain/', '') + '|' if NEW_TESTS.get('./blockchain/') else '') + 'TestR36SCNotFoundLogIsVerbosityGated|TestR36StorageDifferentialSameBlocks|TestR36StoreBlockFailedWriteKeepsCopy|TestR36MigrateOneTxWriteFirst|TestR36StorefsWritesInPlacePinned|TestR36TopoSyncPinned|TestR36TemplateCacheIgnoresPoolFor100ms|TestR36HF4SplitRehearsal|TestR36DVMScenarios|TestR36SimWrapperMatchesChain|TestR36TemplateRegistrationSizeCounted'   # r36 L3
NEW_TESTS['./blockchain/mempool/'] = (NEW_TESTS.get('./blockchain/mempool/', '') + '|' if NEW_TESTS.get('./blockchain/mempool/') else '') + 'TestR35HouseKeepingHeightRace'   # r36 L3
NEW_TESTS['./dvm/'] = (NEW_TESTS.get('./dvm/', '') + '|' if NEW_TESTS.get('./dvm/') else '') + 'TestR36RecursionStopsAtLineBudget|TestR36RecursionCounterHasNoCap|TestR36ParseCacheHitMiss'   # r36 L3
NEW_TESTS['./cmd/dero-wallet-cli/'] = (NEW_TESTS.get('./cmd/dero-wallet-cli/', '') + '|' if NEW_TESTS.get('./cmd/dero-wallet-cli/') else '') + 'TestR36ExitFlagWrittenUnderPromptMutex'   # r36 L3
NEW_TESTS['./cmd/derod/'] = (NEW_TESTS.get('./cmd/derod/', '') + '|' if NEW_TESTS.get('./cmd/derod/') else '') + 'TestR36RedactedArgumentsHidePlacesAndIdentities|TestR36StartupLogsRedactedArguments'   # r36 L4
NEW_TESTS['./walletapi/'] = (NEW_TESTS.get('./walletapi/', '') + '|' if NEW_TESTS.get('./walletapi/') else '') + 'TestR36WalletLogsAddressLengthOnly'   # r36 L4
NEW_TESTS['./blockchain/'] = (NEW_TESTS.get('./blockchain/', '') + '|' if NEW_TESTS.get('./blockchain/') else '') + 'TestR36ConvertDifficultyToBigIsTwoTo256OverD|TestR36CheckPowHashBoundary'   # r36 L4
NEW_TESTS['./glue/txprecheck/'] = (NEW_TESTS.get('./glue/txprecheck/', '') + '|' if NEW_TESTS.get('./glue/txprecheck/') else '') + 'TestR36PeekRingRefusesOutOfRangeRingByte|TestR36PeekRingShortBodiesPass'   # r36 L5
NEW_TESTS['./glue/txcanon/'] = (NEW_TESTS.get('./glue/txcanon/', '') + '|' if NEW_TESTS.get('./glue/txcanon/') else '') + 'TestR36ObserveClassCensusCounts'   # r36 L5
NEW_TESTS['./dvm/'] = (NEW_TESTS.get('./dvm/', '') + '|' if NEW_TESTS.get('./dvm/') else '') + 'TestR36JurorMixAttestV4|TestR36ExhaustivePrizeV32|TestR36ExhaustiveServiceV31|TestR36ExhaustiveAuditV34|TestR36ExhaustiveAuditV35|TestR36ExhaustivePoolV4|TestR36ExhaustiveBeaconV3|TestR36AttestV4ExhaustiveDeep|TestR36AttestV4TreasuryNetOfPaid|TestR36HF4ParserMajorVersion4|TestR36SimFidelityInputs|TestR36SimFidelityInertInputs|TestR36SimGasTxidBranch'   # r36 L6
NEW_TESTS['./p2p/'] = (NEW_TESTS.get('./p2p/', '') + '|' if NEW_TESTS.get('./p2p/') else '') + 'TestR36FastsyncAgreeDefaultOff|TestR36FastsyncAgreeDissentRefused|TestR36FastsyncAgreeAccepted|TestR36FastsyncAgreeOneVotePerHostAndAbstain|TestR36FastsyncAgreeMalformedFailsClosed|TestR36TreeProbeShapeOnly|TestR36AgreePeersServingFirstDistinctHosts|TestR36UnbanSubnetNamesCoveringCIDR'   # r36 L6
NEW_TESTS['./tools/nodehealth/'] = (NEW_TESTS.get('./tools/nodehealth/', '') + '|' if NEW_TESTS.get('./tools/nodehealth/') else '') + 'TestR36UnknownPrunedTaggedAndStrict|TestR36ForkRefEstablishesV3|TestR36ForkRefRefusals'   # r36 L6
NEW_TESTS['./tools/launchd-derod/'] = (NEW_TESTS.get('./tools/launchd-derod/', '') + '|' if NEW_TESTS.get('./tools/launchd-derod/') else '') + 'TestR36PreflightInstalledFollowsLabel'   # r36 L6
NEW_TESTS['./cmd/derod/rpc/'] = (NEW_TESTS.get('./cmd/derod/rpc/', '') + '|' if NEW_TESTS.get('./cmd/derod/rpc/') else '') + 'TestR36EstimateRefusesUnregisteredDest|TestR36CheckExternalTransfersOwnAsset|TestR36EstimateRefusesGasClasses|TestR36EmissionPartialVerified'   # r36 L7
NEW_TESTS['./glue/dvmscreen/'] = (NEW_TESTS.get('./glue/dvmscreen/', '') + '|' if NEW_TESTS.get('./glue/dvmscreen/') else '') + 'TestR36DvmscreenGasClasses|TestR36DvmscreenGasMempool|TestR36DvmscreenGasRepoCensus'   # r36 L7
NEW_TESTS['./glue/emission/'] = (NEW_TESTS.get('./glue/emission/', '') + '|' if NEW_TESTS.get('./glue/emission/') else '') + 'TestR36AuditBooksPartialPanicPayout|TestR36MatchPartialPayoutExact'   # r36 L7
NEW_TESTS['./walletapi/'] = (NEW_TESTS.get('./walletapi/', '') + '|' if NEW_TESTS.get('./walletapi/') else '') + 'TestR36TransferRefusesNonCanonicalDestination|TestR36WalletDecodeUnknownType'   # r36 L7
NEW_TESTS['./p2p/'] = (NEW_TESTS.get('./p2p/', '') + '|' if NEW_TESTS.get('./p2p/') else '') + 'TestR36StateAgreement'   # r36 L7
NEW_TESTS['./dvm/'] = (NEW_TESTS.get('./dvm/', '') + '|' if NEW_TESTS.get('./dvm/') else '') + 'TestR36HexDoublingHashBound'   # r36 L7
NEW_TESTS['./cryptography/crypto/'] = (NEW_TESTS.get('./cryptography/crypto/', '') + '|' if NEW_TESTS.get('./cryptography/crypto/') else '') + 'TestR36FXF1IndependentBaseStructural|TestR36FXF1HonestInnerProduct|TestR36FXF2SeedBindsBlinding'   # r36 L7
NEW_TESTS['./blockchain/'] = (NEW_TESTS.get('./blockchain/', '') + '|' if NEW_TESTS.get('./blockchain/') else '') + 'TestR36ForkGateOldRuleWindow'   # r36 L7
NEW_TESTS['./walletapi/'] = (NEW_TESTS.get('./walletapi/', '') + '|' if NEW_TESTS.get('./walletapi/') else '') + 'TestR36HistoryUndecodable|TestR37DupEntry'   # r36 B418 (forensics/prehf3-r36 merge)
NEW_TESTS['./tools/forensics/scpaths/'] = (NEW_TESTS.get('./tools/forensics/scpaths/', '') + '|' if NEW_TESTS.get('./tools/forensics/scpaths/') else '') + 'TestR36SCPathsAlias|TestR36SCPathsSCBal|TestR36SCPathsGuard'   # r36 B423 D10/D13/D14 helper
OWNED += [f for f in ['blockchain/blockchain.go', 'blockchain/mempool/mempool.go', 'blockchain/mempool/r35_housekeeping_race_test.go', 'blockchain/miner_block.go', 'blockchain/r35_storage_pins_test.go', 'blockchain/r35_topo_write_internal_test.go', 'blockchain/r36_dvm_scenarios_test.go', 'blockchain/r36_hf4_split_rehearsal_test.go', 'blockchain/r36_risk_pins_test.go', 'blockchain/r36_sc_notfound_log_test.go', 'blockchain/r36_sim_wrapper_test.go', 'blockchain/r36_storage_crash_safety_test.go', 'blockchain/r36_storefs_pin_test.go', 'blockchain/r36_template_cache_pin_test.go', 'blockchain/r36_template_reg_cap_test.go', 'blockchain/r36_topo_sync_pin_test.go', 'blockchain/store.go', 'blockchain/storefs.go', 'blockchain/transaction_execute.go', 'cmd/dero-wallet-cli/easymenu_pre_open.go', 'cmd/dero-wallet-cli/main.go', 'cmd/dero-wallet-cli/prompt.go', 'cmd/dero-wallet-cli/r36_exit_flag_race_test.go', 'cmd/derod/argv_redact_r36.go', 'cmd/derod/main.go', 'cmd/derod/r36_argv_redact_test.go', 'cmd/derod/rpc/emission_audit.go', 'cmd/derod/rpc/r34_estimate_guard.go', 'cmd/derod/rpc/r36_estimate_unregistered.go', 'cmd/derod/rpc/rpc_dero_estimategas.go', 'cmd/derod/rpc/strict_hash_r36.go', 'cmd/derod/rpc/strict_hash_r36_test.go', 'cmd/explorer/explorer.go', 'cmd/simulator/simulator.go', 'cmd/webwallet/webwallet_r36_test.go', 'dvm/r36_cache_hitmiss_test.go', 'dvm/r36_exhaustive_test.go', 'dvm/r36_hf4_parser_test.go', 'dvm/r36_juror_mix_test.go', 'dvm/r36_recursion_limit_test.go', 'dvm/r36_sim_fidelity_test.go', 'glue/dvmscreen/dvmscreen.go', 'glue/dvmscreen/r36_gas_screen.go', 'glue/emission/archive.go', 'glue/emission/emission.go', 'glue/strictparams/strictparams.go', 'glue/strictparams/strictparams_r36_test.go', 'glue/txprecheck/window.go', 'p2p/bans.go', 'p2p/chain_bootstrap.go', 'p2p/controller.go', 'p2p/r36_fastsync_agree_test.go', 'p2p/r36_grey_counter.go', 'p2p/r36_inv_budget_test.go', 'p2p/r36_inv_chunk_budget.go', 'p2p/r36_logger_pseudonym.go', 'p2p/r36_logger_pseudonym_test.go', 'p2p/r36_pow_local_recovery.go', 'p2p/r36_pow_local_recovery_test.go', 'p2p/r36_state_agreement.go', 'p2p/r36_unban_cidr_test.go', 'p2p/rpc_treesection.go', 'pow/pow.go', 'tools/launchd-derod/main.go', 'tools/launchd-derod/r36_label_installed_test.go', 'tools/nodehealth/main.go', 'tools/nodehealth/r36_forkref_test.go', 'walletapi/ct_scalarmult_r36.go', 'walletapi/ct_scalarmult_r36_test.go', 'walletapi/daemon_communication.go', 'walletapi/payment_proof_verify.go', 'walletapi/r36_log_privacy_test.go', 'walletapi/r36_wallet_decode.go', 'walletapi/rpcserver/strict_hash_r36.go', 'walletapi/rpcserver/strict_hash_r36_test.go', 'walletapi/wallet_transfer.go'] if f not in OWNED]   # r36 close lanes L2..L7 (Go files only: S2 gofmt_owned)

# r36 close (D-58): lane L1 tests and owned files
NEW_TESTS['./tools/forensics/'] = (NEW_TESTS.get('./tools/forensics/', '') + '|' if NEW_TESTS.get('./tools/forensics/') else '') + 'TestR36ExtractDecodeEqualsSealedRows|TestR36ExtractTornInputIsAnError'   # r36 L1
NEW_TESTS['./tools/forensics/b182deep/'] = (NEW_TESTS.get('./tools/forensics/b182deep/', '') + '|' if NEW_TESTS.get('./tools/forensics/b182deep/') else '') + 'TestR36B182DeepDecodeFixtures|TestR36B182DeepTornInput|TestR36B182DeepStreamLoop'   # r36 L1
NEW_TESTS['./tools/forensics/installcensus/'] = (NEW_TESTS.get('./tools/forensics/installcensus/', '') + '|' if NEW_TESTS.get('./tools/forensics/installcensus/') else '') + 'TestR36InstallCensusFacts|TestR36InstallCensusClassify'   # r36 L1
OWNED += [f for f in ['tools/forensics/b182deep/r36_b182deep_test.go', 'tools/forensics/installcensus/main.go', 'tools/forensics/installcensus/r36_installcensus_test.go', 'tools/forensics/r36_extract_test.go'] if f not in OWNED]   # r36 close lane L1 (Go files only)

# r36 close (D-58): lane L8 tests and owned files
NEW_TESTS['./dvm/'] = (NEW_TESTS.get('./dvm/', '') + '|' if NEW_TESTS.get('./dvm/') else '') + 'TestR36PoolV5InstallPFBound|TestR36PoolV5ClaimLineExact|TestR36PoolV5SoloAndConserve|TestR36PoolV5TwoMembers|TestR36PoolV5Sunset'   # r36 L8
OWNED += [f for f in ['dvm/r36_pool_v5_test.go'] if f not in OWNED]   # r36 close lane L8 (Go files only)

# r36 close (D-58): lane L6 fork T tests and owned files
NEW_TESTS['./glue/txpolicy/'] = (NEW_TESTS.get('./glue/txpolicy/', '') + '|' if NEW_TESTS.get('./glue/txpolicy/') else '') + 'TestR36ReadmitInactiveWithoutReadmitter|TestR36ReadmitSideBlockOnly|TestR36ReadmitMainChainKeepsRefusal|TestR36ReadmitOtherRefusalsUntouched|TestR36ReadmitRefusedKeepsClass|TestR36ReadmitLimitPerWindow'   # r36 L6 fork T
OWNED += [f for f in ['glue/txpolicy/readmit_r36.go', 'glue/txpolicy/txpolicy.go', 'glue/txpolicy/r36_readmit_test.go'] if f not in OWNED]   # r36 close lane L6 fork T (Go files only)

# r36 close (D-60): lanes M1 / coordinator tests and owned files
NEW_TESTS['./blockchain/'] = (NEW_TESTS.get('./blockchain/', '') + '|' if NEW_TESTS.get('./blockchain/') else '') + 'TestR36StartupRewindNoProgressAtHeightOne|TestR36StartupRewindNoProgressAtPruneFloor|TestR36StartupRewindProgresses|TestR36StartupCleanStoreNoRewind'   # r36 M1 B345
NEW_TESTS['./blockchain/mempool/'] = (NEW_TESTS.get('./blockchain/mempool/', '') + '|' if NEW_TESTS.get('./blockchain/mempool/') else '') + 'TestR36DeleteTXSemantics|TestR36DeleteTXLockedUnderRace|TestR36DeleteTXNoSelfDeadlock'   # r36 M1 B382
NEW_TESTS['./tools/storecheck/'] = (NEW_TESTS.get('./tools/storecheck/', '') + '|' if NEW_TESTS.get('./tools/storecheck/') else '') + 'TestR36StorecheckTipSlackTxRace'   # r36 B344
OWNED += [f for f in ['blockchain/mempool/r36_delete_locked_test.go', 'blockchain/r36_startup_rewind_internal_test.go', 'tools/storecheck/main.go', 'tools/storecheck/r36_tipslack_tx_test.go'] if f not in OWNED]   # r36 D-60 (Go files only)

# r36 close (D-58/D-60): lane M4 tests and owned files
NEW_TESTS['./blockchain/'] = (NEW_TESTS.get('./blockchain/', '') + '|' if NEW_TESTS.get('./blockchain/') else '') + 'TestR36WriteTXIdenticalUntouched|TestR36WriteTXReplacesAtomically|TestR36WriteTXFailedRenameKeepsOld|TestR36WriteTXDifferentialSameFiles'   # r36 M4 B344
OWNED += [f for f in ['blockchain/r36_writetx_atomic_test.go'] if f not in OWNED]   # r36 M4 (Go files only)

# r36 close (D-GT-96): lane M3 tests and owned files
NEW_TESTS['./cmd/derod/'] = (NEW_TESTS.get('./cmd/derod/', '') + '|' if NEW_TESTS.get('./cmd/derod/') else '') + 'TestR36MainChainHoldsMainBlockRefuses|TestR36MainChainHoldsSideOnlyReadmits|TestR36MainChainHoldsReadErrorRefuses|TestR36MainChainHoldsRange|TestR36ReadmitTypeRefused|TestR36ReadmitterAttachedInMain'   # r36 M3 GT-B139
OWNED += [f for f in ['cmd/derod/readmit_r36.go', 'cmd/derod/r36_readmit_test.go'] if f not in OWNED]   # r36 M3 (Go files only)

# r36 close: pipeline_20261128T165723 flaky stage — the ban line's address moved to V(3)
NEW_TESTS['./p2p/'] = (NEW_TESTS.get('./p2p/', '') + '|' if NEW_TESTS.get('./p2p/') else '') + 'TestR36BanLineNoAddressBelowV3'   # r36 B303 follow-up
OWNED += [f for f in ['p2p/r36_ban_line_privacy_test.go', 'p2p/penalty.go'] if f not in OWNED]   # r36 (Go files only)

# r36f (D-69, B437 / GT-B181): the GPU paths (full and split) apply --game-tag after the random copy
NEW_TESTS['./cmd/dero-miner/'] = (NEW_TESTS.get('./cmd/dero-miner/', '') + '|' if NEW_TESTS.get('./cmd/dero-miner/') else '') + 'TestR36GPUGameTag'   # r36f B437
OWNED += [f for f in ['cmd/dero-miner/r36_gpu_gametag_test.go'] if f not in OWNED]   # r36f (Go files only)

# r36g (D-70, GT-B185): gt-wallet takes a one-opener lock on each wallet file before any open
NEW_TESTS['./cmd/gt-wallet/'] = (NEW_TESTS.get('./cmd/gt-wallet/', '') + '|' if NEW_TESTS.get('./cmd/gt-wallet/') else '') + 'TestR36gGTWalletOneOpener|TestR36gGTWalletPasswd'   # r36g GT-B185
OWNED += [f for f in ['cmd/gt-wallet/lock_unix.go', 'cmd/gt-wallet/lock_other.go', 'cmd/gt-wallet/r36g_lock_test.go'] if f not in OWNED]   # r36g (Go files only)

if __name__ == '__main__':
    try:
        main()
    except subprocess.TimeoutExpired as _e:                           # r29: a hung command outside S7 (kit/hangkit.Hung)
        event(LAST_START[0], 'FAIL', why='HUNG',
              timeout=_e.timeout, diagnosis=getattr(_e, 'diagnosis', ''), tail=getattr(_e, 'tail', ''))
        finish(10)
