package xswd

import (
	"context"
	"fmt"
	"strings"

	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/walletapi"
	"github.com/deroproject/derohe/walletapi/rpcserver"
)

type HasMethod_Params struct {
	Name string `json:"name"`
}

type Subscribe_Params struct {
	Event rpc.EventType `json:"event"`
}

type Signature_Result struct {
	Signature []byte `json:"signature"`
}

type CheckSignature_Result struct {
	Signer  string `json:"signer"`
	Message string `json:"message"`
}

type GetDaemon_Result struct {
	Endpoint string `json:"endpoint"`
}

func HasMethod(ctx context.Context, p HasMethod_Params) bool {
	w := rpcserver.FromContext(ctx)
	xswd := w.Extra["xswd"].(*XSWD)
	_, ok := xswd.rpcHandler[p.Name]
	return ok
}

func Subscribe(ctx context.Context, p Subscribe_Params) bool {
	w := rpcserver.FromContext(ctx)
	app, _ := w.Extra["app_data"].(*ApplicationData)
	// r34h GT-B54: under the XSWD lock: IsEventTracked / BroadcastEvent read this map from other goroutines
	if x, ok := w.Extra["xswd"].(*XSWD); ok && x != nil {
		x.Lock()
		defer x.Unlock()
	}
	if app == nil || app.RegisteredEvents == nil { // r35 B358: an unaccepted record has no event map (was a panic)
		return false
	}

	_, ok := app.RegisteredEvents[p.Event]
	if ok {
		return false
	}

	app.RegisteredEvents[p.Event] = true

	return true
}

func Unsubscribe(ctx context.Context, p Subscribe_Params) bool {
	w := rpcserver.FromContext(ctx)
	app, _ := w.Extra["app_data"].(*ApplicationData)
	// r34h GT-B54: under the XSWD lock, as Subscribe
	if x, ok := w.Extra["xswd"].(*XSWD); ok && x != nil {
		x.Lock()
		defer x.Unlock()
	}
	if app == nil || app.RegisteredEvents == nil {
		return false
	}

	_, ok := app.RegisteredEvents[p.Event]
	if !ok {
		return false
	}

	delete(app.RegisteredEvents, p.Event)

	return true
}

// SignData returned as DERO signed message
func SignData(ctx context.Context, p []byte) (result Signature_Result, err error) {
	w := rpcserver.FromContext(ctx)
	xswd := w.Extra["xswd"].(*XSWD)
	if xswd.wallet == nil {
		err = fmt.Errorf("XSWD could not sign data")
		return
	}

	result.Signature = xswd.wallet.SignData(p)

	return
}

// CheckSignature of DERO signed message
func CheckSignature(ctx context.Context, p []byte) (result CheckSignature_Result, err error) {
	w := rpcserver.FromContext(ctx)
	xswd := w.Extra["xswd"].(*XSWD)
	if xswd.wallet == nil {
		err = fmt.Errorf("XSWD could not check signature")
		return
	}

	var address *rpc.Address
	var messageBytes []byte
	address, messageBytes, err = xswd.wallet.CheckSignature(p)
	if err != nil {
		return
	}

	result.Signer = address.String()
	result.Message = strings.TrimSpace(string(messageBytes))

	return
}

// GetDaemon endpoint from connected wallet
func GetDaemon(ctx context.Context) (result GetDaemon_Result, err error) {
	if walletapi.Daemon_Endpoint_Active != "" {
		result.Endpoint = walletapi.Daemon_Endpoint_Active
	} else {
		err = fmt.Errorf("XSWD could not get daemon endpoint from wallet")
	}

	return
}
