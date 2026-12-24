package app

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/mobile"
	"github.com/wh3r3ar3you/uptimeforge/internal/xray"
)

// ProxyCheck is what the "add server" form shows for a proxy link: where
// traffic through it leaves the internet, or why it does not work. A
// residential proxy's server is often in another country than its exits, so
// the exit is what the probe's country is taken from.
type ProxyCheck struct {
	OK       bool   `json:"ok"`
	IP       string `json:"ip,omitempty"`
	Country  string `json:"country,omitempty"` // lower-case ISO code, "" when unknown
	Operator string `json:"operator,omitempty"`
	Org      string `json:"org,omitempty"`
	MS       int64  `json:"ms,omitempty"`
	// Code is xray.ProxyError's, or "no_exit" when the proxy let us in and
	// no site answered through it. Error is the same in words.
	Code  string `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
}

const proxyCheckTimeout = 30 * time.Second

// CheckProxy opens a site through a proxy link before it is saved. No error
// repeats the link.
func (a *App) CheckProxy(ctx context.Context, link string) (ProxyCheck, error) {
	l, err := xray.ParseLink(xray.ProxyLink(link))
	if err != nil {
		return ProxyCheck{}, invalid(errors.New("cannot read the proxy link"))
	}
	inst, err := xray.Start(nil, l.Outbound, "")
	if err != nil {
		return ProxyCheck{}, invalid(errors.New("cannot use this proxy link"))
	}
	defer inst.Close()
	ctx, cancel := context.WithTimeout(ctx, proxyCheckTimeout)
	defer cancel()
	start := time.Now()
	ip, err := exitIP(ctx, inst.DialContext)
	if err != nil {
		if pe, ok := errors.AsType[*xray.ProxyError](err); ok {
			return ProxyCheck{Code: pe.Code, Error: pe.Error()}, nil
		}
		return ProxyCheck{Code: "no_exit", Error: err.Error()}, nil
	}
	c := ProxyCheck{OK: true, IP: ip.String(), MS: time.Since(start).Milliseconds()}
	a.fillExit(ctx, &c, ip)
	return c, nil
}

func (a *App) fillExit(ctx context.Context, c *ProxyCheck, ip netip.Addr) {
	n, err := a.geo.Network(ctx, ip)
	if err != nil { // no database yet: an admin on the form waits, as in LocateProxy
		a.wantGeo()
		a.geo.Prepare(ctx)
		if n, err = a.geo.Network(ctx, ip); err != nil {
			return
		}
	}
	c.Country, c.Org, c.Operator = n.Country, n.Org, mobile.Operator(n.ASN, n.Org)
}
