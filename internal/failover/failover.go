// Package failover decides when a VPN node's address is banned and which of
// its spare addresses takes over. A node has a pool: every address its users
// may connect to, in order. The app measures them from points in the filtered
// country with bans' reach checks and, when the one the panel's hosts carry is
// banned, puts the next one that gets through into those hosts.
//
// Nothing here talks to the network: the app (internal/app/failover.go) does.
package failover

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/bans"
	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/remnawave"
)

// How many of the points must fail for an address to count as banned.
const (
	BanMajority = "majority" // more than half (default)
	BanAll      = "all"
	BanAny      = "any"
)

const (
	maxPools = 256
	maxIPs   = 64 // the panel's own limit on a node's addresses
)

// Settings is the whole feature (the "ip_failover" setting).
type Settings struct {
	// Paused stops the checks and the switching; a run by hand still measures.
	Paused bool `json:"paused,omitempty"`
	// Probes measure. Empty: every point the hub places in Russia.
	Probes []string `json:"probes,omitempty"`
	BanAt  string   `json:"ban_at,omitempty"`
	// Every is how often an address in use is checked (default 5m), and
	// SpareEvery a spare one (default 30m).
	Every      string `json:"every,omitempty"`
	SpareEvery string `json:"spare_every,omitempty"`
	// ConfirmAfter: a ban is acted on only if a second run this much later
	// agrees (default 1m).
	ConfirmAfter string `json:"confirm_after,omitempty"`
	// Control is a host:port that is never blocked in the country (default
	// ya.ru:443): a point that reaches none of the addresses nor this one has
	// lost its own internet and does not vote.
	Control string `json:"control,omitempty"`
	Pools   []Pool `json:"pools"`
}

// Pool is one panel node's addresses.
type Pool struct {
	Node    string   `json:"node"` // the panel's node uuid
	Enabled bool     `json:"enabled"`
	IPs     []string `json:"ips"`
	// How the addresses are checked. Empty fields come from the node's hosts.
	Mode string `json:"mode,omitempty"` // checks.ReachTLS or checks.ReachConnect
	Port int    `json:"port,omitempty"`
	SNI  string `json:"sni,omitempty"`
}

func duration(s string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return d
	}
	return def
}

func (s *Settings) EveryD() time.Duration        { return duration(s.Every, 5*time.Minute) }
func (s *Settings) SpareEveryD() time.Duration   { return duration(s.SpareEvery, 30*time.Minute) }
func (s *Settings) ConfirmAfterD() time.Duration { return duration(s.ConfirmAfter, time.Minute) }

const defaultControl = "ya.ru:443"

// ControlTarget is the check that tells a point without internet from a ban.
func (s *Settings) ControlTarget() bans.Target {
	t := bans.Target{Address: s.Control, Mode: checks.ReachConnect, Attempts: 2, Gap: "3s", Timeout: "10s"}
	if s.Control == "" || t.Normalize() != nil {
		t.Address = defaultControl
		_ = t.Normalize()
	}
	// Through a proxy a connection seems up before anything answered: one
	// that hangs is told from a working one only by the site's own answer.
	if t.Port == 443 {
		t.Mode, t.SNI, t.MinBytes = checks.ReachTLS, t.Address, 1
	}
	return t
}

// Pool is a node's pool, nil when it has none.
func (s *Settings) Pool(node string) *Pool {
	for i := range s.Pools {
		if s.Pools[i].Node == node {
			return &s.Pools[i]
		}
	}
	return nil
}

// Normalize validates the settings and writes addresses the canonical way.
func (s *Settings) Normalize() error {
	switch s.BanAt {
	case "", BanMajority, BanAll, BanAny:
	default:
		return errors.New("ban_at must be majority, all or any")
	}
	for _, d := range []struct {
		name, v  string
		min, max time.Duration
	}{
		{"every", s.Every, time.Minute, 24 * time.Hour},
		{"spare_every", s.SpareEvery, time.Minute, 24 * time.Hour},
		{"confirm_after", s.ConfirmAfter, 10 * time.Second, 30 * time.Minute},
	} {
		if d.v == "" {
			continue
		}
		if v, err := time.ParseDuration(d.v); err != nil || v < d.min || v > d.max {
			return fmt.Errorf("%s must be %s…%s", d.name, d.min, d.max)
		}
	}
	if s.Control = strings.TrimSpace(s.Control); s.Control != "" {
		if t := (bans.Target{Address: s.Control, Mode: checks.ReachConnect}); t.Normalize() != nil {
			return errors.New("control must be host:port")
		}
	}
	if len(s.Pools) > maxPools {
		return fmt.Errorf("at most %d nodes", maxPools)
	}
	if s.Pools == nil {
		s.Pools = []Pool{}
	}
	nodes, owner := map[string]bool{}, map[string]string{}
	for i := range s.Pools {
		p := &s.Pools[i]
		if p.Node == "" || nodes[p.Node] {
			return fmt.Errorf("node %q is empty or listed twice", p.Node)
		}
		nodes[p.Node] = true
		if err := p.normalize(); err != nil {
			return err
		}
		for _, ip := range p.IPs {
			if owner[ip] != "" {
				return fmt.Errorf("%s is listed for two nodes", ip)
			}
			owner[ip] = p.Node
		}
	}
	return nil
}

func (p *Pool) normalize() error {
	out := []string{}
	for _, s := range p.IPs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			return fmt.Errorf("%q is not an IP address", s)
		}
		if s = a.Unmap().String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) > maxIPs {
		return fmt.Errorf("at most %d addresses a node", maxIPs)
	}
	p.IPs = out
	switch p.Mode {
	case "", checks.ReachTLS, checks.ReachConnect:
	default:
		return errors.New("mode must be tls, connect or empty")
	}
	if p.Port < 0 || p.Port > 65535 {
		return errors.New("port must be 1…65535")
	}
	p.SNI = strings.TrimSpace(p.SNI)
	if strings.ContainsAny(p.SNI, " ,/*") {
		return errors.New("sni must be one host name")
	}
	return nil
}

// ErrNoCheck: nothing says how to check the node's addresses.
var ErrNoCheck = errors.New("no host or inbound over TCP to check: set the port by hand")

// Target is how the pool's addresses are checked: as the hosts' own clients
// reach them. hosts are the ones that carry an address of the pool; a TLS or
// Reality one is preferred, since only an exchange shows a DPI cut. With no
// usable host the node's inbounds are asked. UDP transports (Hysteria2, QUIC,
// mKCP) cannot be measured, and say so with ErrNoCheck when there is nothing
// else.
func (p *Pool) Target(hosts []remnawave.Host, node remnawave.Node, inbounds map[string]remnawave.Inbound) (bans.Target, error) {
	t := bans.Target{Enabled: true, Attempts: 2, Gap: "3s", Timeout: "15s"}
	var picked bool
	pick := func(mode string, port int, sni string) {
		if port == 0 || (picked && (t.Mode == checks.ReachTLS || mode != checks.ReachTLS)) {
			return
		}
		t.Mode, t.Port, t.SNI, picked = mode, port, sni, true
	}
	sorted := slices.Clone(hosts)
	slices.SortStableFunc(sorted, func(a, b remnawave.Host) int {
		if a.IsDisabled != b.IsDisabled {
			if a.IsDisabled {
				return 1
			}
			return -1
		}
		return a.ViewPosition - b.ViewPosition
	})
	for _, h := range sorted {
		var in remnawave.Inbound
		if h.Inbound.InboundUUID != nil {
			in = inbounds[*h.Inbound.InboundUUID]
		}
		if overUDP(in) || str(h.ALPN) == "h3" {
			continue
		}
		mode := inboundMode(in)
		switch h.SecurityLayer {
		case "TLS":
			mode = checks.ReachTLS
		case "NONE":
			mode = checks.ReachConnect
		default:
			if in.UUID == "" && str(h.SNI) != "" { // its inbound is on no node: the SNI tells
				mode = checks.ReachTLS
			}
		}
		pick(mode, h.Port, firstName(str(h.SNI), inboundSNI(in), str(h.Host)))
	}
	if !picked {
		for _, in := range node.ConfigProfile.ActiveInbounds {
			if in.Port != nil && !overUDP(in) {
				pick(inboundMode(in), *in.Port, firstName(inboundSNI(in)))
			}
		}
	}
	if p.Port > 0 {
		if !picked {
			t.Mode = checks.ReachTLS
		}
		t.Port, picked = p.Port, true
	}
	if p.Mode != "" {
		t.Mode = p.Mode
	}
	if p.SNI != "" {
		t.SNI = p.SNI
	}
	if !picked {
		return t, ErrNoCheck
	}
	if t.Mode != checks.ReachTLS {
		t.SNI = ""
	}
	return t, nil
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func overUDP(in remnawave.Inbound) bool {
	switch strings.ToLower(in.Type) {
	case "hysteria", "hysteria2", "tuic", "wireguard":
		return true
	}
	switch strings.ToLower(str(in.Network)) {
	case "kcp", "mkcp", "quic", "hysteria", "udp":
		return true
	}
	return false
}

func inboundMode(in remnawave.Inbound) string {
	switch strings.ToLower(str(in.Security)) {
	case "tls", "reality":
		return checks.ReachTLS
	}
	return checks.ReachConnect
}

// inboundSNI is the first server name of an inbound's TLS or Reality block.
func inboundSNI(in remnawave.Inbound) string {
	var raw struct {
		Stream struct {
			Reality struct {
				ServerNames []string `json:"serverNames"`
			} `json:"realitySettings"`
			TLS struct {
				ServerName string `json:"serverName"`
			} `json:"tlsSettings"`
		} `json:"streamSettings"`
	}
	_ = json.Unmarshal(in.RawInbound, &raw)
	for _, n := range raw.Stream.Reality.ServerNames {
		if n != "" {
			return n
		}
	}
	return raw.Stream.TLS.ServerName
}

// firstName is the first usable server name: the panel takes several, comma
// separated, and wildcards that it fills per client.
func firstName(lists ...string) string {
	for _, l := range lists {
		for n := range strings.SplitSeq(l, ",") {
			n = strings.TrimSpace(n)
			if rest, ok := strings.CutPrefix(n, "*."); ok {
				n = "www." + rest
			}
			if n != "" && !strings.ContainsAny(n, "* /") {
				return n
			}
		}
	}
	return ""
}

// Settle corrects the points of a run for this use: a TLS server that closes
// on a plain GET (an inbound with no fallback) was reached all the same, and a
// point whose own proxy failed saw nothing.
func Settle(points []bans.Point) {
	for i := range points {
		p := &points[i]
		switch {
		case p.State == bans.DPI && strings.HasPrefix(p.Error, "no answer to the request") && strings.HasSuffix(p.Error, "EOF"):
			p.State, p.Stage, p.Error = bans.Open, "", ""
		case p.State == bans.Failed && (p.Reason == "via" || p.Reason == "config" || p.Reason == "unavailable"):
			p.State = bans.Unknown
		}
	}
}

// Suspects are the points that failed somewhere and got through nowhere.
func Suspects(got map[string][]bans.Point) []string {
	open, failed := map[string]bool{}, map[string]bool{}
	for _, pts := range got {
		for _, p := range pts {
			if p.State == bans.Open {
				open[p.Probe] = true
			} else if o, f := Count([]bans.Point{p}); o+f > 0 {
				failed[p.Probe] = true
			}
		}
	}
	var out []string
	for id := range failed {
		if !open[id] {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// Discard takes a point's vote away everywhere.
func Discard(got map[string][]bans.Point, probe, why string) {
	for _, pts := range got {
		for i := range pts {
			if p := &pts[i]; p.Probe == probe && p.State != bans.Unsupported {
				p.State, p.Stage, p.Error = bans.Unknown, "", why
			}
		}
	}
}

// Count is how many points get through and how many do not; the ones with no
// answer of their own are in neither.
func Count(points []bans.Point) (open, failing int) {
	for _, p := range points {
		switch p.State {
		case bans.Unknown, bans.Unsupported:
		case bans.Open:
			open++
		default:
			failing++
		}
	}
	return open, failing
}

// Judge is an address's verdict: open, partial, banned or unknown.
func Judge(points []bans.Point, banAt string) string {
	open, failing := Count(points)
	banned := failing*2 > open+failing
	switch banAt {
	case BanAll:
		banned = open == 0
	case BanAny:
		banned = failing > 0
	}
	switch {
	case open+failing == 0:
		return bans.VerdictUnknown
	case banned:
		return bans.VerdictBanned
	case failing > 0:
		return bans.VerdictPartial
	}
	return bans.VerdictOpen
}

// Order lists the pool's other addresses as they are tried after ip: the
// ones below it in the list, then from the top, those no host carries first.
func Order(ips []string, ip string, used map[string]bool) []string {
	i := slices.Index(ips, ip)
	var free, busy []string
	for k := 1; k <= len(ips); k++ {
		c := ips[(i+k)%len(ips)]
		if c == ip {
			continue
		}
		if used[c] {
			busy = append(busy, c)
		} else {
			free = append(free, c)
		}
	}
	return append(free, busy...)
}

// Pick is the address to take over: the first in order that every point gets
// through to, else the one most points reach. It must be reached by more
// points than the current one, measured at the same time by the same check:
// when the points themselves or the whole server are at fault nothing is, and
// nothing is switched.
func Pick(order []string, measured map[string][]bans.Point, current []bans.Point, banAt string) string {
	best, bestOpen := "", 0
	now, _ := Count(current)
	for _, ip := range order {
		open, _ := Count(measured[ip])
		if open <= now {
			continue
		}
		switch Judge(measured[ip], banAt) {
		case bans.VerdictOpen:
			return ip
		case bans.VerdictPartial:
			if open > bestOpen {
				best, bestOpen = ip, open
			}
		}
	}
	return best
}
