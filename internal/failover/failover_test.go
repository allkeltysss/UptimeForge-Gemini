package failover

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/wh3r3ar3you/uptimeforge/internal/bans"
	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/remnawave"
)

func pts(states ...string) []bans.Point {
	var out []bans.Point
	for i, s := range states {
		out = append(out, bans.Point{Probe: string(rune('a' + i)), State: s})
	}
	return out
}

func TestJudge(t *testing.T) {
	const o, b, d, u = bans.Open, bans.Blackhole, bans.DPI, bans.Unknown
	for _, c := range []struct {
		states []string
		banAt  string
		want   string
	}{
		{nil, "", bans.VerdictUnknown},
		{[]string{u, u}, "", bans.VerdictUnknown},
		{[]string{o, o}, "", bans.VerdictOpen},
		{[]string{o, b}, "", bans.VerdictPartial}, // half is not most
		{[]string{b, d}, "", bans.VerdictBanned},
		{[]string{o, b, d}, "", bans.VerdictBanned},
		{[]string{o, o, d}, "", bans.VerdictPartial},
		{[]string{b, u}, "", bans.VerdictBanned}, // of those that answered
		{[]string{o, b, d}, BanAll, bans.VerdictPartial},
		{[]string{b, d}, BanAll, bans.VerdictBanned},
		{[]string{o, o, d}, BanAny, bans.VerdictBanned},
		{[]string{u}, BanAny, bans.VerdictUnknown},
	} {
		if got := Judge(pts(c.states...), c.banAt); got != c.want {
			t.Errorf("%v at %q: %s, want %s", c.states, c.banAt, got, c.want)
		}
	}
}

func TestOrderAndPick(t *testing.T) {
	ips := []string{"1", "2", "3", "4"}
	if got := Order(ips, "2", map[string]bool{"2": true, "3": true}); !slices.Equal(got, []string{"4", "1", "3"}) {
		t.Fatalf("order: %v", got)
	}
	if got := Order(ips, "9", nil); !slices.Equal(got, ips) {
		t.Fatalf("order of an unlisted address: %v", got)
	}
	const o, b = bans.Open, bans.Blackhole
	order := []string{"a", "b", "c"}
	for _, c := range []struct {
		name string
		got  map[string][]bans.Point
		now  []bans.Point
		want string
	}{
		{"the first open", map[string][]bans.Point{"a": pts(b, b), "b": pts(o, o), "c": pts(o, o)}, pts(b, b), "b"},
		{"open beats partial", map[string][]bans.Point{"a": pts(o, b), "b": pts(b, b), "c": pts(o, o)}, pts(b, b), "c"},
		{"partial beats a ban", map[string][]bans.Point{"a": pts(b, b), "b": pts(o, b), "c": pts(b, b)}, pts(b, b), "b"},
		{"nothing works", map[string][]bans.Point{"a": pts(b, b), "b": pts(b, b), "c": pts(b, b)}, pts(b, b), ""},
		{"no answer is no proof", map[string][]bans.Point{"a": pts(bans.Unknown), "b": nil}, pts(b, b), ""},
		{"no better than now", map[string][]bans.Point{"a": pts(o, o, b)}, pts(o, o, b, b, b), ""},
	} {
		if got := Pick(order, c.got, c.now, ""); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A server that closes on a plain GET was reached; one that is cut by a reset
// was not. A point without internet has no vote.
func TestSettleSuspects(t *testing.T) {
	p := []bans.Point{
		{Probe: "a", State: bans.DPI, Reason: "reset", Error: "no answer to the request: EOF"},
		{Probe: "b", State: bans.DPI, Reason: "reset", Error: "no answer to the request: read: connection reset by peer"},
		{Probe: "c", State: bans.DPI, Reason: "stalled", Error: "no answer to the request: i/o timeout"},
		{Probe: "d", State: bans.Failed, Reason: "via"},
	}
	Settle(p)
	if p[0].State != bans.Open || p[1].State != bans.DPI || p[2].State != bans.DPI || p[3].State != bans.Unknown {
		t.Fatalf("%+v", p)
	}
	got := map[string][]bans.Point{"1": pts(bans.Open, bans.Blackhole, bans.Unknown), "2": pts(bans.Blackhole, bans.Blackhole, bans.Unknown)}
	if s := Suspects(got); !slices.Equal(s, []string{"b"}) {
		t.Fatalf("suspects: %v", s)
	}
	Discard(got, "b", "offline")
	if Judge(got["1"], "") != bans.VerdictOpen || Judge(got["2"], "") != bans.VerdictBanned || got["2"][1].Error != "offline" {
		t.Fatalf("%+v", got)
	}
}

func TestTarget(t *testing.T) {
	s := func(v string) *string { return &v }
	n := func(v int) *int { return &v }
	in := func(id, typ, network, security, raw string, port int) remnawave.Inbound {
		return remnawave.Inbound{UUID: id, Type: typ, Network: s(network), Security: s(security), Port: n(port), RawInbound: json.RawMessage(raw)}
	}
	all := map[string]remnawave.Inbound{
		"reality": in("reality", "vless", "tcp", "reality", `{"streamSettings":{"realitySettings":{"serverNames":["","front.example"]}}}`, 443),
		"plain":   in("plain", "shadowsocks", "tcp", "none", `{}`, 8388),
		"hy2":     in("hy2", "hysteria2", "udp", "tls", `{}`, 8443),
	}
	host := func(inbound string, port int, layer, sni string, pos int) remnawave.Host {
		h := remnawave.Host{Port: port, SecurityLayer: layer, ViewPosition: pos}
		h.Inbound.InboundUUID = &inbound
		if sni != "" {
			h.SNI = &sni
		}
		return h
	}
	node := func(ids ...string) remnawave.Node {
		var x remnawave.Node
		for _, id := range ids {
			x.ConfigProfile.ActiveInbounds = append(x.ConfigProfile.ActiveInbounds, all[id])
		}
		return x
	}
	off := host("reality", 9443, "DEFAULT", "", 0)
	off.IsDisabled = true
	for _, c := range []struct {
		name  string
		pool  Pool
		hosts []remnawave.Host
		node  remnawave.Node
		mode  string
		port  int
		sni   string
	}{
		{"reality by its inbound", Pool{}, []remnawave.Host{host("reality", 443, "DEFAULT", "", 0)}, node(), checks.ReachTLS, 443, "front.example"},
		{"the host's SNI, the first of several", Pool{}, []remnawave.Host{host("reality", 443, "DEFAULT", "*.a.example, b.example", 0)}, node(), checks.ReachTLS, 443, "www.a.example"},
		{"TLS is preferred to plain TCP", Pool{}, []remnawave.Host{host("plain", 8388, "DEFAULT", "", 0), host("reality", 443, "DEFAULT", "", 1)}, node(), checks.ReachTLS, 443, "front.example"},
		{"a live host is preferred to a disabled one", Pool{}, []remnawave.Host{off, host("reality", 443, "DEFAULT", "", 5)}, node(), checks.ReachTLS, 443, "front.example"},
		{"TLS in front of a plain inbound", Pool{}, []remnawave.Host{host("plain", 443, "TLS", "cdn.example", 0)}, node(), checks.ReachTLS, 443, "cdn.example"},
		{"UDP is skipped", Pool{}, []remnawave.Host{host("hy2", 8443, "DEFAULT", "", 0), host("plain", 8388, "DEFAULT", "x.example", 1)}, node(), checks.ReachConnect, 8388, ""},
		{"no host: the node's inbounds", Pool{}, nil, node("hy2", "plain", "reality"), checks.ReachTLS, 443, "front.example"},
		{"set by hand", Pool{Port: 2053, SNI: "mine.example", Mode: checks.ReachTLS}, []remnawave.Host{host("plain", 8388, "DEFAULT", "", 0)}, node(), checks.ReachTLS, 2053, "mine.example"},
		{"only a port, over UDP hosts", Pool{Port: 22, Mode: checks.ReachConnect}, []remnawave.Host{host("hy2", 8443, "DEFAULT", "", 0)}, node(), checks.ReachConnect, 22, ""},
	} {
		got, err := c.pool.Target(c.hosts, c.node, all)
		if err != nil || got.Mode != c.mode || got.Port != c.port || got.SNI != c.sni {
			t.Errorf("%s: %s %d %q %v", c.name, got.Mode, got.Port, got.SNI, err)
		}
	}
	if _, err := (&Pool{}).Target([]remnawave.Host{host("hy2", 8443, "DEFAULT", "", 0)}, node("hy2"), all); !errors.Is(err, ErrNoCheck) {
		t.Errorf("UDP only: %v", err)
	}
}

func TestNormalize(t *testing.T) {
	s := Settings{Pools: []Pool{{Node: "n", IPs: []string{" 203.0.113.1 ", "::ffff:203.0.113.1", "", "2001:DB8::1"}}}}
	if err := s.Normalize(); err != nil || !slices.Equal(s.Pools[0].IPs, []string{"203.0.113.1", "2001:db8::1"}) {
		t.Fatalf("%v %v", s.Pools, err)
	}
	if c := s.ControlTarget(); c.Key() != "ya.ru:443" || c.Mode != checks.ReachTLS || c.SNI != "ya.ru" {
		t.Fatalf("control: %+v", c)
	}
	if c := (&Settings{Control: "192.0.2.1:80"}).ControlTarget(); c.Key() != "192.0.2.1:80" || c.Mode != checks.ReachConnect {
		t.Fatalf("a control of one's own: %+v", c)
	}
	for name, bad := range map[string]Settings{
		"a name":        {Pools: []Pool{{Node: "n", IPs: []string{"de.example"}}}},
		"two nodes":     {Pools: []Pool{{Node: "n", IPs: []string{"203.0.113.1"}}, {Node: "m", IPs: []string{"203.0.113.1"}}}},
		"a node twice":  {Pools: []Pool{{Node: "n"}, {Node: "n"}}},
		"mode":          {Pools: []Pool{{Node: "n", Mode: "ssh"}}},
		"too often":     {Every: "10s"},
		"ban_at":        {BanAt: "half"},
		"control":       {Control: "ya.ru"},
		"several names": {Pools: []Pool{{Node: "n", SNI: "a, b"}}},
	} {
		if bad.Normalize() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
