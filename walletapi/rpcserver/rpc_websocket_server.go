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

package rpcserver

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/channel"
	"github.com/creachadair/jrpc2/handler"
	"github.com/creachadair/jrpc2/jhttp"
	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/glue/rwc"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/walletapi"
	"github.com/go-logr/logr"
	"github.com/gorilla/websocket"
)

//import "github.com/creachadair/jrpc2/server"

/* this file implements the rpcserver api, so as wallet and block explorer tools can work without migration */

// all components requiring access to blockchain must use , this struct to communicate
// this structure must be update while mutex
type RPCServer struct {
	srv        *http.Server
	mux        *http.ServeMux
	logger     logr.Logger
	user       string
	password   string
	Exit_Event chan bool // blockchain is shutting down and we must quit ASAP
	sync.RWMutex
}

var client_connections sync.Map

func RPCServer_Start(wallet *walletapi.Wallet_Disk, title string) (*RPCServer, error) {
	var r RPCServer

	r.logger = globals.Logger.WithName(title) // all components must use this logger

	r.Exit_Event = make(chan bool)

	if globals.Arguments["--rpc-login"] != nil { // this was verified at startup
		userpass := globals.Arguments["--rpc-login"].(string)
		parts := strings.SplitN(userpass, ":", 2)
		r.user = parts[0]
		r.password = parts[1]
	}

	go r.Run(wallet)
	atomic.AddUint32(&globals.Subsystem_Active, 1) // increment subsystem

	return &r, nil
}

// shutdown the rpc server component
func (r *RPCServer) RPCServer_Stop() {
	r.Lock()
	defer r.Unlock()

	close(r.Exit_Event) // send signal to all connections to exit

	if r.srv != nil {
		r.srv.Shutdown(context.Background()) // shutdown the server
	}
	// TODO we  must wait for connections to kill themselves
	time.Sleep(1 * time.Second)
	r.logger.Info("RPC Shutdown")
	atomic.AddUint32(&globals.Subsystem_Active, ^uint32(0)) // this decrement 1 fom subsystem
}

// check basic authrizaion
func hasbasicauthfailed(rpcserver *RPCServer, w http.ResponseWriter, r *http.Request) bool {
	if rpcserver.user == "" {
		if !unauthenticated_request_allowed(r) { // cross-site / DNS-rebinding browser request (origin_guard.go)
			rpcserver.logger.V(1).Info("refused browser request to unauthenticated wallet RPC", "origin", r.Header.Get("Origin"), "host", r.Host)
			w.WriteHeader(403)
			io.WriteString(w, "Forbidden: cross-origin request to a wallet RPC without --rpc-login")
			return true
		}
		return false
	}
	u, p, ok := r.BasicAuth()
	if !ok {
		w.WriteHeader(401)
		io.WriteString(w, "Authorization Required")
		return true
	}
	if subtle.ConstantTimeCompare([]byte(u), []byte(rpcserver.user)) != 1 || subtle.ConstantTimeCompare([]byte(p), []byte(rpcserver.password)) != 1 {
		w.WriteHeader(401)
		io.WriteString(w, "Authorization Required")
		return true
	}

	if globals.Arguments["--allow-rpc-password-change"] != nil && globals.Arguments["--allow-rpc-password-change"].(bool) == true {

		if r.Header.Get("Pass") != "" {
			rpcserver.password = r.Header.Get("Pass")
		}
	}

	return false

}

// setup handlers
func (rpcserver *RPCServer) Run(wallet *walletapi.Wallet_Disk) {

	var wallet_apis WalletContext

	wallet_apis.logger = rpcserver.logger
	wallet_apis.wallet = wallet

	var options = &jrpc2.ServerOptions{AllowPush: true, NewContext: func() context.Context { return context.WithValue(context.Background(), "wallet_context", &wallet_apis) }}
	// create a new mux
	rpcserver.mux = http.NewServeMux()

	default_address := "127.0.0.1:" + fmt.Sprintf("%d", config.Mainnet.Wallet_RPC_Default_Port)
	if !globals.IsMainnet() {
		default_address = "127.0.0.1:" + fmt.Sprintf("%d", config.Testnet.Wallet_RPC_Default_Port)
	}

	if _, ok := globals.Arguments["--rpc-bind"]; ok && globals.Arguments["--rpc-bind"] != nil {
		addr, err := net.ResolveTCPAddr("tcp", globals.Arguments["--rpc-bind"].(string))
		if err != nil {
			rpcserver.logger.Error(err, "--rpc-bind address is invalid")
		} else {
			if addr.Port == 0 {
				rpcserver.logger.Info("RPC server is disabled, No ports will be opened for RPC")
				return
			} else {
				default_address = addr.String()
			}
		}
	}

	rpcserver.logger.Info("Wallet RPC/Websocket server starting", "address", default_address)
	if rpcserver.user == "" && !bind_is_loopback(default_address) {
		rpcserver.logger.Error(nil, "WARNING: wallet RPC is reachable from the network WITHOUT --rpc-login: anyone who can reach it can spend this wallet", "address", default_address)
	}
	rpcserver.Lock()
	rpcserver.srv = NewWalletHTTPServer(default_address, rpcserver.mux) // r20: header/idle timeouts (http_timeouts.go)
	rpcserver.Unlock()

	// Bridge HTTP to the JSON-RPC server.
	var bridge = jhttp.NewBridge(WalletHandler, &jhttp.BridgeOptions{Server: options})

	translate_http_to_jsonrpc_and_vice_versa := wallet_json_rpc_handler(rpcserver, bridge) // r25 B40 (r25_content_type.go)

	ws_handler := func(w http.ResponseWriter, r *http.Request) {
		var ws_server *jrpc2.Server
		defer func() {
			if r := recover(); r != nil { // safety so if anything wrong happens, verification fails
				rpcserver.logger.V(1).Error(nil, "Recovered while processing websocket request", "r", r, "stack", debug.Stack())
			}
			if ws_server != nil {
				client_connections.Delete(ws_server)
			}
		}()
		if hasbasicauthfailed(rpcserver, w, r) {
			return
		}

		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			rpcserver.logger.V(1).Error(err, "upgrade:")
			return
		}
		defer c.Close()

		input_output := rwc.NewLimited(c, rwc.MaxMessageSize)
		ws_server = jrpc2.NewServer(servicemux, options).Start(channel.RawJSON(input_output, input_output))
		client_connections.Store(ws_server, 1)
		ws_server.Wait()
	}

	rpcserver.mux.HandleFunc("/json_rpc", translate_http_to_jsonrpc_and_vice_versa)
	rpcserver.mux.HandleFunc("/ws", ws_handler)
	rpcserver.mux.HandleFunc("/", hello)

	// handle SC installer,        // this will install an sc an

	rpcserver.mux.HandleFunc("/install_sc", func(w http.ResponseWriter, req *http.Request) { // translate call internally,  how to do it using a single json request
		var p rpc.Transfer_Params

		if hasbasicauthfailed(rpcserver, w, req) {
			return
		}

		b, err := read_install_sc_body(w, req)
		defer req.Body.Close()
		if err != nil {
			code := 500
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				code = http.StatusRequestEntityTooLarge
			}
			http.Error(w, err.Error(), code)
			return
		}

		p.SC_Code = string(b) // encode as base64
		p.Ringsize = 2        // experts need not use this, they have direct call to do it

		if result, err := transfer(context.WithValue(context.Background(), "wallet_context", &wallet_apis), p, default_transfer_options()); err != nil {
			fmt.Fprintf(w, err.Error())
			return
		} else {
			if err := json.NewEncoder(w).Encode(result); err != nil {
				fmt.Fprintf(w, err.Error())
				return
			}
		}
	})

	// handle nasty http requests
	//r.mux.HandleFunc("/getheight", getheight)

	//if DEBUG_MODE {
	// r.mux.HandleFunc("/debug/pprof/", pprof.Index)

	// Register pprof handlers individually if required
	/*		r.mux.HandleFunc("/debug/pprof/", pprof.Index)
			r.mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
			r.mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
			r.mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
			r.mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	*/

	/*
	       // Register pprof handlers individually if required
	   r.mux.HandleFunc("/cdebug/pprof/", pprof.Index)
	   r.mux.HandleFunc("/cdebug/pprof/cmdline", pprof.Cmdline)
	   r.mux.HandleFunc("/cdebug/pprof/profile", pprof.Profile)
	   r.mux.HandleFunc("/cdebug/pprof/symbol", pprof.Symbol)
	   r.mux.HandleFunc("/cdebug/pprof/trace", pprof.Trace)
	*/

	// register metrics handler
	//	r.mux.HandleFunc("/metrics", prometheus.InstrumentHandler("dero", promhttp.HandlerFor(metrics.Registry, promhttp.HandlerOpts{})))

	//}

	//r.mux.HandleFunc("/json_rpc/debug", mr.ServeDebug)

	if err := rpcserver.srv.ListenAndServe(); err != http.ErrServerClosed {
		rpcserver.logger.Error(err, "ListenAndServe failed")
	}

}

// INSTALL_SC_MAX_BODY bounds the /install_sc body (upstream read it with an unbounded ioutil.ReadAll, so one request
// could make the wallet buffer any amount of memory). A smart contract must fit one transaction (300 KiB), so the
// websocket ceiling of glue/rwc is far above any legitimate code.
const INSTALL_SC_MAX_BODY = rwc.MaxMessageSize

func read_install_sc_body(w http.ResponseWriter, req *http.Request) ([]byte, error) {
	req.Body = http.MaxBytesReader(w, req.Body, INSTALL_SC_MAX_BODY)
	return ioutil.ReadAll(req.Body)
}

func hello(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, "DERO BLOCKCHAIN Hello world!")
}

var upgrader = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }} // use default options

type WalletContext struct {
	logger logr.Logger
	wallet *walletapi.Wallet_Disk
	// Add any extra customizable data in context
	Extra map[string]interface{}
} // exports daemon status and other RPC apis

func WalletEcho(ctx context.Context, args []string) string {
	return "WALLET " + strings.Join(args, " ")
}

// used to verify whether the connection is alive
func Ping(ctx context.Context) string {
	return "Pong "
}

func Echo(ctx context.Context, args []string) string {
	return "DERO " + strings.Join(args, " ")
}

// r36 B298/B154: strict_new = handler.New + the strict hash / datatype param check (strict_hash_r36.go)
var WalletHandler = handler.Map{
	"Echo":                     strict_new(WalletEcho),
	"getaddress":               strict_new(GetAddress),
	"GetAddress":               strict_new(GetAddress),
	"getbalance":               strict_new(GetBalance),
	"GetBalance":               strict_new(GetBalance),
	"getheight":                strict_new(GetHeight),
	"GetHeight":                strict_new(GetHeight),
	"get_transfer_by_txid":     strict_new(GetTransferbyTXID),
	"GetTransferbyTXID":        strict_new(GetTransferbyTXID),
	"get_transfers":            strict_new(GetTransfers),
	"GetTransfers":             strict_new(GetTransfers),
	"get_transfers_paged":      strict_new(GetTransfersPaged),
	"GetTransfersPaged":        strict_new(GetTransfersPaged),
	"make_integrated_address":  strict_new(MakeIntegratedAddress),
	"MakeIntegratedAddress":    strict_new(MakeIntegratedAddress),
	"split_integrated_address": strict_new(SplitIntegratedAddress),
	"SplitIntegratedAddress":   strict_new(SplitIntegratedAddress),
	"query_key":                strict_new(QueryKey),
	"QueryKey":                 strict_new(QueryKey),
	"transfer":                 strict_new(Transfer),
	"Transfer":                 strict_new(Transfer),
	"transfer_split":           strict_new(Transfer),
	"scinvoke":                 strict_new(ScInvoke),
	"VerifyPaymentProof":       strict_new(VerifyPaymentProof), // r35 B361: receiver-side amount authentication
	"verify_payment_proof":     strict_new(VerifyPaymentProof),
}

var servicemux = handler.ServiceMap{
	"DERO": handler.Map{
		"Echo": handler.New(Echo),
		"Ping": handler.New(Ping),
	},
	"WALLET": WalletHandler,
}

func FromContext(ctx context.Context) *WalletContext {
	u, ok := ctx.Value("wallet_context").(*WalletContext)
	if !ok {
		panic("cannot find wallet context")
	}
	return u
}

func NewWalletContext(logger logr.Logger, wallet *walletapi.Wallet_Disk) *WalletContext {
	return &WalletContext{
		logger: logger,
		wallet: wallet,
		Extra:  make(map[string]interface{}),
	}
}
