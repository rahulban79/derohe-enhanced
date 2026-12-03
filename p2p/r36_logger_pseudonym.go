package p2p

// r36 B303 (R31 d3, B269 (c) residual): a connection's logger was named by the peer's address,
// logger.WithName("incoming").WithName(remote_addr.String()), so every line on it, ERRORs included ("This peer should
// be banned and terminated", rpc_notifications.go), printed `P2P.incoming.<ip>:<port>` on the console. The logger is now
// named by a pseudonym: "peer-" + 8 hex of a keyed hash of the address's host under a per-process random key (stable
// for a host during one run, so the lines of one peer still group; unlinkable across runs and to anyone without the
// key). The address itself is written once per connection at V(3) ("connection address"), so a ban or a debug session
// can still map the pseudonym back. Logging only: no wire message, verdict, penalty or peer-table rule changes.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"

	"github.com/go-logr/logr"
)

var conn_name_key = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err) // crypto/rand never fails on supported platforms; a fixed key would make the names linkable
	}
	return k
}()

// conn_pseudonym is the name a connection's logger carries in place of its address.
func conn_pseudonym(addr net.Addr) string {
	if addr == nil {
		return "peer-unknown"
	}
	host := addr.String()
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	m := hmac.New(sha256.New, conn_name_key)
	m.Write([]byte(host))
	return "peer-" + hex.EncodeToString(m.Sum(nil)[:4])
}

// conn_logger is the logger of one connection: direction, then the pseudonym; the address only at V(3).
func conn_logger(base logr.Logger, direction string, addr net.Addr) logr.Logger {
	l := base.WithName(direction).WithName(conn_pseudonym(addr))
	if addr != nil {
		l.V(3).Info("connection address", "addr", addr.String())
	}
	return l
}
