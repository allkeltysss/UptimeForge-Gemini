package xray

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Checks behind a SOCKS5 proxy dial it here rather than through xray-core,
// whose client differs from what people try a proxy with (curl) in two ways:
// it offers the login alone, so a proxy that lets the hub's address in
// without one refuses it, and it hides every failure behind "closed pipe".
// UDP, and links chained through the proxy, still go through xray-core.

// ProxyError is a failure of the upstream proxy itself, not of what is
// checked through it. Its text names no address and no credential.
type ProxyError struct {
	// Code: dns, refused, unreachable, timeout, not_socks, auth, no_auth,
	// blocked, closed.
	Code string
	text string
}

func (e *ProxyError) Error() string { return "upstream proxy: " + e.text }

func proxyErr(code, text string) error { return &ProxyError{Code: code, text: text} }

type socksDialer struct {
	addr, user, pass string
}

// socksOf is the dialer of a socks outbound as parseSimpleProxy makes it;
// nil for any other.
func socksOf(o Outbound) *socksDialer {
	if o == nil || o["protocol"] != "socks" || o["streamSettings"] != nil {
		return nil
	}
	raw, err := json.Marshal(o["settings"])
	if err != nil {
		return nil
	}
	var s struct {
		Address    string
		Port       int
		User, Pass string
	}
	if json.Unmarshal(raw, &s) != nil || s.Address == "" || s.Port <= 0 {
		return nil
	}
	return &socksDialer{addr: net.JoinHostPort(s.Address, strconv.Itoa(s.Port)), user: s.User, pass: s.Pass}
}

// socksLoginTimeout bounds connecting to the proxy and the login. It is
// under the usual timeout of a check, which net/http does not tell a dialer.
const socksLoginTimeout = 8 * time.Second

// socksConnectTimeout bounds the proxy's wait for the target where the
// caller's context has no deadline: net/http detaches it from its dials, and
// a proxy that never answers would hold the connection for good.
var socksConnectTimeout = time.Minute

// open connects to the proxy and logs in. It may take most of ctx's time but
// not all of it, so a proxy that is down is told from a silent target.
func (d *socksDialer) open(ctx context.Context) (conn net.Conn, noAuth bool, err error) {
	if len(d.user) > 255 || len(d.pass) > 255 {
		return nil, false, proxyErr("auth", "the login or the password is longer than SOCKS5 allows (255 bytes)")
	}
	limit := socksLoginTimeout
	if at, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(at)*4/5)
	}
	pctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	conn, err = (&net.Dialer{}).DialContext(pctx, "tcp", d.addr)
	if err != nil {
		var de *net.DNSError
		switch {
		case ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded):
			return nil, false, ctx.Err()
		case errors.As(err, &de) && de.IsNotFound:
			return nil, false, proxyErr("dns", "its host name does not resolve")
		case errors.Is(err, syscall.ECONNREFUSED):
			return nil, false, proxyErr("refused", "it refused the connection: wrong port, or it is down")
		case pctx.Err() != nil:
			return nil, false, proxyErr("timeout", "no connection to it in time")
		}
		return nil, false, proxyErr("unreachable", "cannot connect to it")
	}
	stop := context.AfterFunc(pctx, func() { conn.Close() })
	noAuth, err = d.login(conn)
	if !stop() && err == nil {
		err = net.ErrClosed
	}
	if err == nil {
		return conn, noAuth, nil
	}
	conn.Close()
	var pe *ProxyError
	switch {
	case errors.As(err, &pe):
		return nil, false, err
	case ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, false, ctx.Err()
	case pctx.Err() != nil:
		return nil, false, proxyErr("timeout", "it accepted the connection and did not answer")
	}
	return nil, false, proxyErr("closed", "it closed the connection before the login: not a SOCKS5 port, or this hub's address is not allowed")
}

func (d *socksDialer) login(conn net.Conn) (noAuth bool, err error) {
	hello := []byte{5, 1, 0}
	if d.user != "" {
		hello = []byte{5, 2, 0, 2} // as curl: with the login or without
	}
	if _, err := conn.Write(hello); err != nil {
		return false, err
	}
	var b [2]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return false, err
	}
	switch {
	case b[0] != 5:
		return false, proxyErr("not_socks", "it does not speak SOCKS5 (an HTTP proxy? use http://)")
	case b[1] == 0:
		return true, nil
	case b[1] != 2 || d.user == "":
		return false, proxyErr("no_auth", "it wants a login and a password")
	}
	req := append([]byte{1, byte(len(d.user))}, d.user...)
	req = append(append(req, byte(len(d.pass))), d.pass...)
	if _, err := conn.Write(req); err != nil {
		return false, err
	}
	rejected := proxyErr("auth", "it rejected the login or the password")
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) {
			return false, rejected // many just hang up on a wrong password
		}
		return false, err
	}
	if b[1] != 0 {
		return false, rejected
	}
	return false, nil
}

// dial opens a TCP connection to addr through the proxy. Names are resolved
// by the proxy. It returns once the proxy says the target answered.
func (d *socksDialer) dial(ctx context.Context, addr string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("bad port %q", portText)
	}
	req := []byte{5, 1, 0}
	if ip, err := netip.ParseAddr(host); err != nil {
		if len(host) > 255 {
			return nil, errors.New("host name too long")
		}
		req = append(append(req, 3, byte(len(host))), host...)
	} else if ip = ip.Unmap().WithZone(""); ip.Is4() {
		req = append(append(req, 1), ip.AsSlice()...)
	} else {
		req = append(append(req, 4), ip.AsSlice()...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))

	conn, _, err := d.open(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(socksConnectTimeout))
	if _, err = conn.Write(req); err == nil {
		err = readReply(conn)
	}
	conn.SetDeadline(time.Time{})
	if err != nil {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("the proxy got no answer from the target: %w", ctx.Err())
		}
		return nil, err
	}
	return &ctxConn{Conn: conn, stop: stop}, nil
}

// readReply reads the answer to CONNECT. Its texts carry the words
// checks.reasonOf knows ("connection refused", "no route"); a rule of the
// proxy's own is the proxy's failure, not the target's.
func readReply(r io.Reader) error {
	var b [4]byte
	if n, err := io.ReadFull(r, b[:]); err != nil && (n < 2 || b[1] == 0) {
		return fmt.Errorf("the proxy closed the connection instead of connecting to the target: %w", err)
	}
	switch b[1] {
	case 0:
	case 1:
		return errors.New("the proxy could not connect to the target (general failure)")
	case 2:
		return proxyErr("blocked", "it does not allow connections to this address or port")
	case 3:
		return errors.New("the proxy could not connect to the target: network is unreachable")
	case 4:
		return errors.New("the proxy could not connect to the target: no route to host")
	case 5:
		return errors.New("the proxy could not connect to the target: connection refused")
	case 6:
		return errors.New("the proxy could not connect to the target: no route to host (TTL expired)")
	default:
		return fmt.Errorf("the proxy could not connect to the target (code %d)", b[1])
	}
	// The bound address is of no use, but it has to be read off.
	n := 0
	switch b[3] {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return err
		}
		n = int(l[0])
	default:
		return proxyErr("not_socks", "its answer is not SOCKS5")
	}
	_, err := io.ReadFull(r, make([]byte, n+2))
	return err
}

// authChoices remembers which proxies let us in without the login we have.
var authChoices struct {
	sync.Mutex
	m map[socksDialer]authChoice
}

type authChoice struct {
	noAuth bool
	at     time.Time
}

const authChoiceTTL = 10 * time.Minute

// SettleAuth readies a proxy for a link chained through it by xray-core,
// which offers the login alone: a socks proxy that wants none gets the
// outbound without it. The proxy is asked once in a while, and one that does
// not let us in is a ProxyError. Other outbounds are returned as they are.
func SettleAuth(ctx context.Context, via Outbound) (Outbound, error) {
	d := socksOf(via)
	if d == nil {
		return via, nil
	}
	c := &authChoices
	c.Lock()
	got, ok := c.m[*d]
	c.Unlock()
	if !ok || time.Since(got.at) > authChoiceTTL {
		conn, noAuth, err := d.open(ctx)
		if err != nil {
			return nil, err
		}
		conn.Close()
		got = authChoice{noAuth, time.Now()}
		c.Lock()
		if c.m == nil || len(c.m) > 1000 {
			c.m = map[socksDialer]authChoice{}
		}
		c.m[*d] = got
		c.Unlock()
	}
	if !got.noAuth || d.user == "" {
		return via, nil
	}
	out, err := clone(via)
	if err != nil {
		return nil, err
	}
	if s, ok := out["settings"].(map[string]any); ok {
		delete(s, "user")
		delete(s, "pass")
	}
	return out, nil
}

// ProxyLink writes an upstream proxy the way the rest of the hub reads it. A
// link ParseLink takes stays as it is. Sellers also hand proxies out as
// host:port:login:password and login:password@host:port, which are taken for
// socks5, and with characters in the password that a URL has to escape.
func ProxyLink(raw string) string {
	raw = strings.TrimSpace(raw)
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		scheme, rest = "socks5", raw
	}
	switch strings.ToLower(scheme) {
	case "socks", "socks5", "socks5h", "http", "https":
	default:
		return raw
	}
	if ok {
		// "u:1/x@host:1080" parses as host u, port 1: an "@" left over
		// behind an authority without a login gives it away.
		if u, err := url.Parse(raw); err == nil && (u.User != nil || !strings.Contains(rest, "@")) {
			if _, _, err := splitHostPort(u); err == nil {
				return raw
			}
		}
	}
	var hostport, user, pass string
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		hostport = rest[i+1:]
		user, pass, _ = strings.Cut(rest[:i], ":")
	} else if p := strings.SplitN(rest, ":", 4); len(p) == 4 && isPort(p[1]) {
		hostport, user, pass = p[0]+":"+p[1], p[2], p[3]
	} else if len(p) == 2 {
		hostport = rest
	} else {
		return raw
	}
	hostport, _, _ = strings.Cut(hostport, "#")
	hostport = strings.TrimSuffix(hostport, "/")
	host, port, err := net.SplitHostPort(hostport)
	if err != nil || host == "" || !isPort(port) || strings.ContainsAny(host, "/?# ") {
		return raw
	}
	u := url.URL{Scheme: strings.ToLower(scheme), Host: hostport}
	if user != "" {
		u.User = url.UserPassword(unescaped(user), unescaped(pass))
	}
	return u.String()
}

func isPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0
}

// unescaped decodes %XX where the text is written with it.
func unescaped(s string) string {
	if v, err := url.PathUnescape(s); err == nil {
		return v
	}
	return s
}
