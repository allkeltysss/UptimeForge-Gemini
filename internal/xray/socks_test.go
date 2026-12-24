package xray

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// socksServer is a SOCKS5 proxy with the quirks of real ones.
type socksServer struct {
	login    bool // wants u / p
	hang     bool // accepts and says nothing
	hangup   bool // hangs up on a wrong password instead of answering
	reply    byte // answers CONNECT with this code
	stuck    bool // never answers CONNECT
	garbage  bool // speaks HTTP
	noBind   bool // answers CONNECT with an empty name for the bound address
	greeted  atomic.Int32
	connects atomic.Int32
}

func (s *socksServer) start(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); s.serve(c) }()
		}
	}()
	return ln.Addr().String()
}

func (s *socksServer) serve(c net.Conn) {
	if s.hang {
		io.Copy(io.Discard, c)
		return
	}
	if s.garbage {
		io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			return make([]byte, n)
		}
		return b
	}
	methods := read(int(read(2)[1]))
	s.greeted.Add(1)
	want := byte(0)
	if s.login {
		want = 2
	}
	if !strings.Contains(string(methods), string(want)) {
		c.Write([]byte{5, 0xff})
		return
	}
	c.Write([]byte{5, want})
	if s.login {
		user := read(int(read(2)[1]))
		pass := read(int(read(1)[0]))
		if string(user) != "u" || string(pass) != "p" {
			if !s.hangup {
				c.Write([]byte{1, 1})
			}
			return
		}
		c.Write([]byte{1, 0})
	}
	var host string
	switch read(4)[3] {
	case 1:
		host = net.IP(read(4)).String()
	case 4:
		host = net.IP(read(16)).String()
	case 3:
		host = string(read(int(read(1)[0])))
	}
	b := read(2)
	s.connects.Add(1)
	if s.stuck {
		io.Copy(io.Discard, c)
		return
	}
	if s.reply != 0 {
		c.Write([]byte{5, s.reply, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(b[0])<<8|int(b[1]))))
	if err != nil {
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	if s.noBind {
		c.Write([]byte{5, 0, 0, 3, 0, 0, 0}) // an empty name as the bound address
	} else {
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	}
	go io.Copy(up, c)
	io.Copy(c, up)
}

// hello is a TCP server that greets and closes.
func hello(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "hello")
			c.Close()
		}
	}()
	return ln.Addr().String()
}

func readThrough(t *testing.T, target, via Outbound, addr string) (string, error) {
	t.Helper()
	inst, err := Start(target, via, "")
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := inst.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	b, err := io.ReadAll(c)
	return string(b), err
}

func proxyOutbound(t *testing.T, link string) Outbound {
	t.Helper()
	l, err := ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	return l.Outbound
}

// Whatever curl gets through, a probe does: with a login, without one, and
// with a login the proxy does not ask for.
func TestSocksDial(t *testing.T) {
	addr := hello(t)
	_, port, _ := net.SplitHostPort(addr)
	for name, tc := range map[string]struct {
		srv    *socksServer
		scheme string
		auth   string
		addr   string
	}{
		"login":                  {&socksServer{login: true}, "socks5", "u:p@", addr},
		"no login":               {&socksServer{}, "socks5", "", addr},
		"login not asked for":    {&socksServer{}, "socks5", "u:p@", addr},
		"socks5h, a host name":   {&socksServer{login: true}, "socks5h", "u:p@", "localhost:" + port},
		"empty bound address":    {&socksServer{noBind: true}, "socks5", "", addr},
		"socks, an old spelling": {&socksServer{login: true}, "socks", "u:p@", addr},
	} {
		got, err := readThrough(t, nil, proxyOutbound(t, tc.scheme+"://"+tc.auth+tc.srv.start(t)), tc.addr)
		if err != nil || got != "hello" {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

// A failure of the proxy is told from a failure of the target, and neither
// text shows the login or the proxy's address.
func TestSocksErrors(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := closed.Addr().String()
	closed.Close()
	for name, tc := range map[string]struct {
		srv  *socksServer
		auth string
		code string // "" is the target's failure
		text string
	}{
		"down":                 {nil, "u:p@", "refused", "refused"},
		"silent":               {&socksServer{hang: true}, "u:p@", "timeout", "did not answer"},
		"HTTP":                 {&socksServer{garbage: true}, "u:p@", "not_socks", "http://"},
		"wrong password":       {&socksServer{login: true}, "u:s3cret@", "auth", "rejected"},
		"wrong password, EOF":  {&socksServer{login: true, hangup: true}, "u:s3cret@", "auth", "rejected"},
		"no login given":       {&socksServer{login: true}, "", "no_auth", "wants a login"},
		"rule of the proxy":    {&socksServer{reply: 2}, "", "blocked", "does not allow"},
		"target refused":       {&socksServer{reply: 5}, "", "", "connection refused"},
		"target has no route":  {&socksServer{reply: 4}, "", "", "no route"},
		"target, general code": {&socksServer{reply: 1}, "", "", "general failure"},
	} {
		addr := down
		if tc.srv != nil {
			addr = tc.srv.start(t)
		}
		_, err := readThrough(t, nil, proxyOutbound(t, "socks5://"+tc.auth+addr), "192.0.2.1:443")
		if err == nil {
			t.Errorf("%s: connected", name)
			continue
		}
		var pe *ProxyError
		code := ""
		if errors.As(err, &pe) {
			code = pe.Code
		}
		if code != tc.code || !strings.Contains(err.Error(), tc.text) {
			t.Errorf("%s: code %q, %v", name, code, err)
		}
		if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), addr) {
			t.Errorf("%s: the error shows the proxy: %v", name, err)
		}
	}
}

// A proxy that never says whether the target answered does not hold the dial
// for good, even where the caller set no deadline.
func TestSocksConnectTimeout(t *testing.T) {
	old := socksConnectTimeout
	defer func() { socksConnectTimeout = old }()
	socksConnectTimeout = 200 * time.Millisecond
	d := socksOf(proxyOutbound(t, "socks5://"+(&socksServer{stuck: true}).start(t)))
	done := make(chan error, 1)
	go func() { _, err := d.dial(context.Background(), "192.0.2.1:443"); done <- err }()
	select {
	case err := <-done:
		var ne net.Error
		var pe *ProxyError
		if !errors.As(err, &ne) || !ne.Timeout() || errors.As(err, &pe) {
			t.Fatalf("want the target's timeout, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting")
	}
}

// A link chained through the proxy goes through xray-core, which offers the
// login alone: SettleAuth drops it for a proxy that does not ask for it.
func TestSettleAuthChain(t *testing.T) {
	addr := hello(t)
	inner := proxyOutbound(t, "socks5://"+(&socksServer{}).start(t))
	open := &socksServer{}
	via := proxyOutbound(t, "socks5://u:p@"+open.start(t))
	if got, _ := readThrough(t, inner, via, addr); got == "hello" {
		t.Fatal("xray-core takes a proxy without a login now: SettleAuth is not needed")
	}
	for range 2 {
		settled, err := SettleAuth(context.Background(), via)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := readThrough(t, inner, settled, addr); err != nil || got != "hello" {
			t.Fatalf("through the chain: %q, %v", got, err)
		}
	}
	if via["settings"].(map[string]any)["user"] != "u" {
		t.Error("the caller's outbound was changed")
	}

	strict := &socksServer{login: true}
	via = proxyOutbound(t, "socks5://u:p@"+strict.start(t))
	for range 3 {
		settled, err := SettleAuth(context.Background(), via)
		if err != nil || settled["settings"].(map[string]any)["user"] != "u" {
			t.Fatalf("a proxy that asks for the login: %v, %v", settled, err)
		}
	}
	if n := strict.greeted.Load(); n != 1 {
		t.Errorf("the proxy was asked %d times, want once", n)
	}
	if _, err := SettleAuth(context.Background(), proxyOutbound(t, "socks5://u:no@"+strict.start(t))); err == nil {
		t.Error("a wrong password passed")
	}
	vless := proxyOutbound(t, "vless://id@h.example:443")
	if got, err := SettleAuth(context.Background(), vless); err != nil || got["protocol"] != "vless" {
		t.Errorf("another protocol: %v, %v", got, err)
	}
}

func TestProxyLink(t *testing.T) {
	for in, want := range map[string]struct {
		link, host string
		port       int
		user, pass string
	}{
		"socks5://u:p@h.example:1080":      {"", "h.example", 1080, "u", "p"},
		"socks5h://u:p%40s@h.example:1":    {"", "h.example", 1, "u", "p@s"},
		"socks5://1.2.3.4:1080#@my proxy":  {"", "1.2.3.4", 1080, "", ""},
		"h.example:1080:user-country-ru:p": {"socks5://user-country-ru:p@h.example:1080", "h.example", 1080, "user-country-ru", "p"},
		"h.example:1080:u:p:q":             {"socks5://u:p%3Aq@h.example:1080", "h.example", 1080, "u", "p:q"},
		"u:p@h.example:1080":               {"socks5://u:p@h.example:1080", "h.example", 1080, "u", "p"},
		" 1.2.3.4:1080 ":                   {"socks5://1.2.3.4:1080", "1.2.3.4", 1080, "", ""},
		"http://h.example:3128:u:p":        {"http://u:p@h.example:3128", "h.example", 3128, "u", "p"},
		"socks5://u:p@s#1%/x@1.2.3.4:1080": {"socks5://u:p%40s%231%25%2Fx@1.2.3.4:1080", "1.2.3.4", 1080, "u", "p@s#1%/x"},
		"socks5://u:1/x@1.2.3.4:1080":      {"socks5://u:1%2Fx@1.2.3.4:1080", "1.2.3.4", 1080, "u", "1/x"},
	} {
		got := ProxyLink(in)
		if want.link == "" {
			want.link = strings.TrimSpace(in)
		}
		if got != want.link || ProxyLink(got) != got {
			t.Errorf("ProxyLink(%q) = %q, want %q", in, got, want.link)
		}
		l, err := ParseLink(got)
		if err != nil {
			t.Errorf("%q: %v", got, err)
			continue
		}
		s := l.Outbound["settings"].(map[string]any)
		user, _ := s["user"].(string)
		pass, _ := s["pass"].(string)
		if l.Host != want.host || l.Port != want.port || user != want.user || pass != want.pass {
			t.Errorf("%q: %s %d %q %q", in, l.Host, l.Port, user, pass)
		}
	}
	for _, same := range []string{"", "garbage", "vless://id@h:443", "h.example:port:u:p", "https://"} {
		if got := ProxyLink(same); got != same {
			t.Errorf("ProxyLink(%q) = %q", same, got)
		}
	}
	if _, err := ParseLink("socks5://u:s3cret#x@h:1080"); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("an unreadable link: %v", err)
	}
}
