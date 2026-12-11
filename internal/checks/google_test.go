package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

// googlePage is the sign-in page cut down to what matters: the region field
// a megabyte in, among hidden inputs that look like it.
func googlePage(region string) string {
	pad := strings.Repeat(`<div jsname="x">filler</div>`, 40000)
	return pad + `<input type="hidden" name="domain" value=""><input type="hidden" name="region" value="` + region +
		`" jscontroller="kSPLL"><input type="hidden" name="" value="">` + pad[:5000]
}

func TestScanRegion(t *testing.T) {
	for _, region := range []string{"DE", "RU", "ZZ"} {
		// One byte at a time: the field is split across every read boundary there is.
		got, err := scanRegion(iotest.OneByteReader(strings.NewReader(googlePage(region))))
		if err != nil || got != region {
			t.Fatalf("%s: got %q, %v", region, got, err)
		}
	}
	got, err := scanRegion(strings.NewReader(googlePage("de")))
	if err != nil || got != "DE" {
		t.Fatalf("lower case: got %q, %v", got, err)
	}
	for name, page := range map[string]string{
		"no field":    strings.Repeat("<p>nothing</p>", 1000),
		"empty value": googlePage(""),
		"odd value":   googlePage("Russia"),
	} {
		if _, err := scanRegion(strings.NewReader(page)); !errors.Is(err, errNoRegion) {
			t.Fatalf("%s: want errNoRegion, got %v", name, err)
		}
	}
}

func TestRegionList(t *testing.T) {
	got, err := regionList(" ru, by;cn\nRU ir ")
	if err != nil || strings.Join(got, ",") != "RU,BY,CN,IR" {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", " , ", "RUS", "R1", "Россия"} {
		if _, err := regionList(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	s := &Spec{ID: "g", Type: "google-region", Params: map[string]string{"deny_regions": "RUS"}}
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "deny_regions") {
		t.Fatalf("validate: %v", err)
	}
	s.Params["deny_regions"] = "ru,by"
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if info, _ := TypeOf("google-region"); info.Interval.D() != 15*time.Minute {
		t.Fatalf("default interval %v", info.Interval.D())
	}
}

// googleFake answers the sign-in page per way out: a network for the
// probe's own dialer ("tcp4" from the default route, "tcp" through an
// upstream proxy) or an exit IP the check binds to. Google sees each exit IP
// apart and may place them in different countries.
type googleFake struct {
	mu     sync.Mutex
	dialed []string
	srv    map[string]*httptest.Server // way out -> server; nil: unreachable from there
}

func newGoogleFake(t *testing.T, answers map[string]http.HandlerFunc) *googleFake {
	t.Helper()
	g := &googleFake{srv: map[string]*httptest.Server{}}
	for from, h := range answers {
		if h == nil {
			g.srv[from] = nil
			continue
		}
		s := httptest.NewServer(h)
		t.Cleanup(s.Close)
		g.srv[from] = s
	}
	old, oldFrom := googleRegionURL, dialFrom
	googleRegionURL = "http://accounts.google.test/v3/signin/identifier?flowName=GlifSetupAndroid"
	dialFrom = func(src netip.Addr) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp4" {
				return nil, fmt.Errorf("exit IP %s dialed over %s", src, network)
			}
			s, ok := g.srv[src.String()]
			if !ok {
				// What Linux says binding to an address the machine does not have.
				return nil, fmt.Errorf("dial tcp4 %s:0->%s: bind: cannot assign requested address", src, addr)
			}
			return g.connect(ctx, "from "+src.String(), s, addr)
		}
	}
	t.Cleanup(func() { googleRegionURL, dialFrom = old, oldFrom })
	return g
}

func (g *googleFake) connect(ctx context.Context, way string, s *httptest.Server, addr string) (net.Conn, error) {
	g.mu.Lock()
	g.dialed = append(g.dialed, way)
	g.mu.Unlock()
	if s == nil {
		return nil, fmt.Errorf("dial tcp4 %s: connect: network is unreachable", addr)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
}

// dial is the probe's own dialer.
func (g *googleFake) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return g.connect(ctx, network, g.srv[network], addr)
}

func (g *googleFake) ways() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return strings.Join(slices.Sorted(slices.Values(g.dialed)), ",")
}

func region(code string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.UserAgent(), "Firefox") || r.URL.Query().Get("flowName") != "GlifSetupAndroid" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, googlePage(code))
	}
}

func runGoogle(t *testing.T, g *googleFake, params map[string]string, via json.RawMessage, exit ...string) Result {
	t.Helper()
	s := &Spec{ID: "g", Type: "google-region", Timeout: Duration(10 * time.Second), Params: params}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	env := &Env{Dial: g.dial, Via: via}
	for _, ip := range exit {
		env.ExitIPs = append(env.ExitIPs, netip.MustParseAddr(ip))
	}
	return Run(context.Background(), s, env)
}

const (
	exitA = "203.0.113.5"
	exitB = "203.0.113.6"
	exitC = "198.51.100.7"
)

func TestGoogleRegion(t *testing.T) {
	t.Run("default route, IPv4 only", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": region("DE"), "tcp6": region("RU"), "tcp": region("RU")})
		r := runGoogle(t, g, nil, nil)
		wantUp(t, r)
		if r.Info["region"] != "DE" || len(r.Info) != 1 || g.ways() != "tcp4" {
			t.Fatalf("info %v, dialed %s", r.Info, g.ways())
		}
	})
	t.Run("default route placed in Russia", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": region("RU")})
		r := runGoogle(t, g, nil, nil)
		wantDown(t, r, "google_region")
		if r.Error != "Google region RU" || !r.Settled || r.Info["region"] != "RU" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("every exit IP asked from itself", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": region("RU"), exitA: region("DE"), exitB: region("NL"), exitC: region("FI")})
		r := runGoogle(t, g, nil, nil, exitA, exitB, exitC)
		wantUp(t, r)
		if r.Info[exitA] != "DE" || r.Info[exitB] != "NL" || r.Info[exitC] != "FI" || len(r.Info) != 3 {
			t.Fatalf("info %v", r.Info)
		}
		// The default route is not asked: the node's users leave from the exit IPs.
		if g.ways() != "from "+exitC+",from "+exitA+",from "+exitB {
			t.Fatalf("dialed %s", g.ways())
		}
	})
	t.Run("some exit IPs placed in Russia", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{exitA: region("RU"), exitB: region("DE"), exitC: region("RU")})
		r := runGoogle(t, g, nil, nil, exitA, exitB, exitC)
		wantDown(t, r, "google_region")
		if r.Error != "Google region RU ("+exitA+", "+exitC+")" || !r.Settled || r.Info[exitB] != "DE" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("two denied regions", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{exitA: region("RU"), exitB: region("BY")})
		if r := runGoogle(t, g, nil, nil, exitA, exitB); r.Error != "Google region RU ("+exitA+"), BY ("+exitB+")" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("own deny list", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{exitA: region("ZZ"), exitB: region("DE")})
		wantUp(t, runGoogle(t, g, nil, nil, exitA, exitB)) // unknown to Google is not a denied country by default
		r := runGoogle(t, g, map[string]string{"deny_regions": "zz, ru"}, nil, exitA, exitB)
		if r.Status != Down || r.Error != "Google region ZZ ("+exitA+")" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("exit IP not on the server", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{exitA: region("DE")})
		r := runGoogle(t, g, nil, nil, exitA, exitB)
		wantDown(t, r, "config")
		if r.Error != exitB+": not an address of this server" || r.Info[exitA] != "DE" || r.Info[exitB] != "n/a (config)" {
			t.Fatalf("%+v", r)
		}
		// A denied region is what the alert is about, whatever else is wrong.
		g = newGoogleFake(t, map[string]http.HandlerFunc{exitA: region("RU")})
		if r := runGoogle(t, g, nil, nil, exitA, exitB); r.Reason != "google_region" || r.Error != "Google region RU ("+exitA+")" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("Google unreachable", func(t *testing.T) {
		g := newGoogleFake(t, nil)
		r := runGoogle(t, g, nil, nil)
		wantDown(t, r, "unreachable")
		if r.Settled {
			t.Fatal("a network failure is retried soon, like any other check's")
		}
		g = newGoogleFake(t, map[string]http.HandlerFunc{exitA: region("DE"), exitB: nil})
		r = runGoogle(t, g, nil, nil, exitA, exitB)
		wantDown(t, r, "unreachable")
		if !strings.HasPrefix(r.Error, exitB+": ") || r.Settled {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("Google refuses", func(t *testing.T) {
		limited := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": limited})
		r := runGoogle(t, g, nil, nil)
		wantDown(t, r, "http_status")
		if r.Error != "HTTP 429" || !r.Settled {
			t.Fatalf("%+v", r)
		}
		// What Google said is the story, not the exit IP it could not be reached from.
		g = newGoogleFake(t, map[string]http.HandlerFunc{exitA: nil, exitB: limited})
		if r := runGoogle(t, g, nil, nil, exitA, exitB); r.Reason != "http_status" || r.Error != exitB+": HTTP 429" || !r.Settled {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("page changed", func(t *testing.T) {
		changed := func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>new sign-in</html>") }
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": changed})
		r := runGoogle(t, g, nil, nil)
		wantDown(t, r, "bad_response")
		if !r.Settled {
			t.Fatal("a page without the field is not retried within seconds")
		}
	})
	t.Run("through an upstream proxy", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp": region("RU"), exitA: region("DE")})
		// The proxy decides how it leaves; the probe's own exit IPs are not its.
		r := runGoogle(t, g, nil, json.RawMessage(`{"protocol":"socks"}`), exitA)
		wantDown(t, r, "google_region")
		if r.Error != "Google region RU" || r.Info["region"] != "RU" || g.ways() != "tcp" {
			t.Fatalf("%+v, dialed %s", r, g.ways())
		}
	})
	t.Run("legacy ip_family is refused here", func(t *testing.T) {
		s := &Spec{ID: "g", Type: "google-region", Params: map[string]string{"ip_family": "both"}}
		if err := s.Validate(); err == nil {
			t.Fatal("the hub drops it on load; a spec carrying it is a bug")
		}
	})
}

func TestDialFromBindsSource(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- err.Error()
			return
		}
		got <- c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().String()
		c.Close()
	}()
	src := netip.MustParseAddr("127.0.0.2") // all of 127/8 is this machine's on Linux
	c, err := dialFrom(src)(context.Background(), "tcp4", ln.Addr().String())
	if err != nil {
		t.Skipf("no 127.0.0.2 here: %v", err)
	}
	c.Close()
	if from := <-got; from != "127.0.0.2" {
		t.Fatalf("connected from %s", from)
	}
	// An address the machine does not have is named as such.
	_, err = dialFrom(netip.MustParseAddr("192.0.2.123"))(context.Background(), "tcp4", ln.Addr().String())
	if err == nil || !notLocal(err) {
		t.Fatalf("got %v", err)
	}
}
