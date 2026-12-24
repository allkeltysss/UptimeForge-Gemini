package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/store/pgtest"
)

// socksStub accepts one login-less SOCKS5 hello and then does as told.
func socksStub(t *testing.T, after func(c net.Conn)) string {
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
			go func() {
				defer c.Close()
				b := make([]byte, 64)
				c.Read(b)
				after(c)
			}()
		}
	}()
	return ln.Addr().String()
}

// The check shows where the proxy leaves the internet, whatever its server's
// address says, and otherwise why it does not work, without the link.
func TestCheckProxy(t *testing.T) {
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()})
	defer a.Store.Close()
	a.geo = fakeGeo{"85.140.1.2": "ru"}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ip=85.140.1.2\n") }))
	defer site.Close()
	old := exitURLs
	defer func() { exitURLs = old }()
	exitURLs = []string{site.URL}
	ctx := context.Background()

	good := socksStub(t, func(c net.Conn) {
		c.Write([]byte{5, 0})
		c.Read(make([]byte, 64))
		up, err := net.Dial("tcp", strings.TrimPrefix(site.URL, "http://"))
		if err != nil {
			return
		}
		defer up.Close()
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go io.Copy(up, c)
		io.Copy(c, up)
	})
	for _, link := range []string{"socks5h://u:s3cret@" + good, good + ":u:s3cret"} {
		got, err := a.CheckProxy(ctx, link)
		if err != nil || !got.OK || got.IP != "85.140.1.2" || got.Country != "ru" {
			t.Errorf("a working proxy: %+v, %v", got, err)
		}
	}
	reject := socksStub(t, func(c net.Conn) { c.Write([]byte{5, 2}); c.Read(make([]byte, 64)); c.Write([]byte{1, 1}) })
	got, err := a.CheckProxy(ctx, "socks5://u:s3cret@"+reject)
	if err != nil || got.OK || got.Code != "auth" || strings.Contains(got.Error, "s3cret") || strings.Contains(got.Error, reject) {
		t.Errorf("a wrong password: %+v, %v", got, err)
	}
	dead := socksStub(t, func(c net.Conn) {
		c.Write([]byte{5, 0})
		c.Read(make([]byte, 64))
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
	})
	if got, err := a.CheckProxy(ctx, "socks5://"+dead); err != nil || got.OK || got.Code != "no_exit" {
		t.Errorf("no site opens: %+v, %v", got, err)
	}
	var ve *ValidationError
	if _, err := a.CheckProxy(ctx, "garbage-with-s3cret"); !errors.As(err, &ve) || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a bad link: %v", err)
	}

	// Saved, a seller's format becomes a link, whose login viewers never see.
	if _, err := a.SaveProbe(ctx, hub.ProbeConfig{ID: "ru", Via: "203.0.113.7:1080:u:s3cret"}, true); err != nil {
		t.Fatal(err)
	}
	for _, p := range a.Probes() {
		if p.ID == "ru" && p.Via != "socks5://u:s3cret@203.0.113.7:1080" {
			t.Errorf("saved as %q", p.Via)
		}
	}
}
