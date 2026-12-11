package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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

// googleFake answers the sign-in page per address family: the dialer sends
// tcp4 to one server and tcp6 to another, as Google sees a dual-stack node
// at two addresses it may place in two countries.
type googleFake struct {
	mu     sync.Mutex
	dialed []string
	srv    map[string]*httptest.Server // network -> server; missing: unreachable
}

func newGoogleFake(t *testing.T, answers map[string]http.HandlerFunc) *googleFake {
	t.Helper()
	g := &googleFake{srv: map[string]*httptest.Server{}}
	for network, h := range answers {
		s := httptest.NewServer(h)
		t.Cleanup(s.Close)
		g.srv[network] = s
	}
	old := googleRegionURL
	googleRegionURL = "http://accounts.google.test/v3/signin/identifier?flowName=GlifSetupAndroid"
	t.Cleanup(func() { googleRegionURL = old })
	return g
}

func (g *googleFake) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	g.mu.Lock()
	g.dialed = append(g.dialed, network)
	g.mu.Unlock()
	s, ok := g.srv[network]
	if !ok {
		return nil, fmt.Errorf("dial %s %s: connect: network is unreachable", network, addr)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
}

func (g *googleFake) networks() string {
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

func runGoogle(t *testing.T, g *googleFake, params map[string]string, via json.RawMessage) Result {
	t.Helper()
	s := &Spec{ID: "g", Type: "google-region", Timeout: Duration(10 * time.Second), Params: params}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	return Run(context.Background(), s, &Env{Dial: g.dial, Via: via})
}

func TestGoogleRegion(t *testing.T) {
	t.Run("both families abroad", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": region("DE"), "tcp6": region("NL")})
		r := runGoogle(t, g, nil, nil)
		wantUp(t, r)
		if r.Info["region_ipv4"] != "DE" || r.Info["region_ipv6"] != "NL" || g.networks() != "tcp4,tcp6" {
			t.Fatalf("info %v, dialed %s", r.Info, g.networks())
		}
	})
	t.Run("IPv6 placed in Russia", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": region("DE"), "tcp6": region("RU")})
		r := runGoogle(t, g, nil, nil)
		wantDown(t, r, "google_region")
		if r.Error != "Google region RU (IPv6)" || !r.Settled || r.Info["region_ipv4"] != "DE" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("both in Russia", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": region("RU"), "tcp6": region("RU")})
		if r := runGoogle(t, g, nil, nil); r.Error != "Google region RU (IPv4, IPv6)" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("two denied regions", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": region("RU"), "tcp6": region("BY")})
		if r := runGoogle(t, g, nil, nil); r.Error != "Google region RU (IPv4), BY (IPv6)" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("one family asked", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": region("DE"), "tcp6": region("RU")})
		r := runGoogle(t, g, map[string]string{"ip_family": "ipv4"}, nil)
		wantUp(t, r)
		if g.networks() != "tcp4" || r.Info["region_ipv4"] != "DE" || len(r.Info) != 1 {
			t.Fatalf("info %v, dialed %s", r.Info, g.networks())
		}
		g = newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": region("DE"), "tcp6": region("RU")})
		wantDown(t, runGoogle(t, g, map[string]string{"ip_family": "ipv6"}, nil), "google_region")
	})
	t.Run("own deny list", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": region("ZZ"), "tcp6": region("DE")})
		wantUp(t, runGoogle(t, g, nil, nil)) // unknown to Google is not a denied country by default
		r := runGoogle(t, g, map[string]string{"deny_regions": "zz, ru"}, nil)
		if r.Status != Down || r.Error != "Google region ZZ (IPv4)" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("no IPv6 on the server", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": region("DE")})
		r := runGoogle(t, g, nil, nil)
		wantUp(t, r)
		if r.Info["region_ipv4"] != "DE" || r.Info["region_ipv6"] != "n/a (unreachable)" {
			t.Fatalf("info %v", r.Info)
		}
		g = newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": region("RU")})
		wantDown(t, runGoogle(t, g, nil, nil), "google_region")
	})
	t.Run("Google unreachable", func(t *testing.T) {
		g := newGoogleFake(t, nil)
		r := runGoogle(t, g, nil, nil)
		wantDown(t, r, "unreachable")
		if r.Settled {
			t.Fatal("a network failure is retried soon, like any other check's")
		}
	})
	t.Run("Google refuses", func(t *testing.T) {
		limited := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": limited, "tcp6": limited})
		r := runGoogle(t, g, nil, nil)
		wantDown(t, r, "http_status")
		if r.Error != "HTTP 429" || !r.Settled {
			t.Fatalf("%+v", r)
		}
		// What Google said is the story, not the family the probe has no route for.
		g = newGoogleFake(t, map[string]http.HandlerFunc{"tcp6": limited})
		if r := runGoogle(t, g, nil, nil); r.Reason != "http_status" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("page changed", func(t *testing.T) {
		changed := func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>new sign-in</html>") }
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp4": changed, "tcp6": changed})
		r := runGoogle(t, g, nil, nil)
		wantDown(t, r, "bad_response")
		if !r.Settled {
			t.Fatal("a page without the field is not retried within seconds")
		}
	})
	t.Run("through an upstream proxy", func(t *testing.T) {
		g := newGoogleFake(t, map[string]http.HandlerFunc{"tcp": region("RU")})
		r := runGoogle(t, g, nil, json.RawMessage(`{"protocol":"socks"}`))
		wantDown(t, r, "google_region")
		if r.Error != "Google region RU" || r.Info["region"] != "RU" || g.networks() != "tcp" {
			t.Fatalf("%+v, dialed %s", r, g.networks())
		}
	})
}
