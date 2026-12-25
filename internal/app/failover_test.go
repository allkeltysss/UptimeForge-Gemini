package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/bans"
	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/failover"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/notify"
	"github.com/wh3r3ar3you/uptimeforge/internal/remnawave"
	"github.com/wh3r3ar3you/uptimeforge/internal/store/pgtest"
)

// foWorld is a panel with one node and its hosts, and a country where some
// addresses are banned for some points.
type foWorld struct {
	mu        sync.Mutex
	hosts     map[string]string // host uuid -> address
	connected bool
	disabled  bool
	denyList  bool
	denyWrite map[string]bool // host uuids the panel refuses to change
	patches   []string

	banned map[string]string // "probe ip" or "ip" -> state
	noNet  map[string]bool   // points without internet
	ran    map[string]int    // ip -> checks
	after  func(ip string)   // called on each check
	sent   []notify.FailoverNotice
	probes []hub.ProbeStatus
}

func (w *foWorld) panel() http.Handler {
	host := func(id string) string {
		return fmt.Sprintf(`{"uuid":%q,"viewPosition":1,"remark":"host %s","address":%q,"port":443,"sni":null,"host":null,"alpn":null,"isDisabled":%v,
"securityLayer":"DEFAULT","inbound":{"configProfileUuid":"p","configProfileInboundUuid":"in"},"nodes":["n1"]}`, id, id, w.hosts[id], id == "off")
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		switch {
		case r.URL.Path == "/api/nodes/":
			fmt.Fprintf(rw, `{"response":[{"uuid":"n1","name":"DE-1","address":"198.51.100.1","isConnected":%v,"isDisabled":%v,"usersOnline":1,
"ips":[{"ip":"198.51.100.1","status":"INBOUND"}],"configProfile":{"activeInbounds":[{"uuid":"in","profileUuid":"p","tag":"R","type":"vless","network":"tcp",
"security":"reality","port":443,"rawInbound":{"streamSettings":{"realitySettings":{"serverNames":["front.example"]}}}}]}}]}`, w.connected, w.disabled)
		case r.URL.Path == "/api/hosts/" && w.denyList:
			rw.WriteHeader(http.StatusForbidden)
			io.WriteString(rw, `{"message":"Forbidden resource"}`)
		case r.URL.Path == "/api/hosts/" && r.Method == http.MethodGet:
			var out []string
			for id := range w.hosts {
				out = append(out, host(id))
			}
			slices.Sort(out)
			io.WriteString(rw, `{"response":[`+strings.Join(out, ",")+`]}`)
		case r.URL.Path == "/api/hosts/" && r.Method == http.MethodPatch:
			var b struct{ UUID, Address string }
			_ = json.NewDecoder(r.Body).Decode(&b)
			if w.denyWrite[b.UUID] {
				rw.WriteHeader(http.StatusForbidden)
				io.WriteString(rw, `{"message":"Forbidden resource"}`)
				return
			}
			w.hosts[b.UUID] = b.Address
			w.patches = append(w.patches, b.UUID+"="+b.Address)
			io.WriteString(rw, `{"response":`+host(b.UUID)+`}`)
		default:
			io.WriteString(rw, `{"response":{}}`)
		}
	})
}

func (w *foWorld) run(_ context.Context, spec checks.Spec, probes []string) []hub.RunOutcome {
	w.mu.Lock()
	defer w.mu.Unlock()
	ip := spec.Params["host"]
	w.ran[ip]++
	if w.after != nil {
		w.after(ip)
	}
	var out []hub.RunOutcome
	for _, p := range probes {
		st := w.banned[p+" "+ip]
		if st == "" {
			st = w.banned[ip]
		}
		if w.noNet[p] {
			st = bans.Blackhole
		}
		r := &checks.Result{Status: checks.Up, Info: map[string]string{}}
		switch st {
		case bans.Blackhole:
			r.Status, r.Reason, r.Info["stage"] = checks.Down, "timeout", "connect"
		case bans.DPI:
			r.Status, r.Reason, r.Info["stage"] = checks.Down, "stalled", "handshake"
		}
		out = append(out, hub.RunOutcome{Probe: p, Name: p, Result: r})
	}
	return out
}

func (w *foWorld) kinds() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, n := range w.sent {
		out = append(out, n.Kind)
	}
	return strings.Join(out, " ")
}

func (w *foWorld) set(f func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f()
}

const (
	ip1 = "198.51.100.1"
	ip2 = "198.51.100.2"
	ip3 = "198.51.100.3"
)

func foApp(t *testing.T) (*App, *foWorld) {
	w := &foWorld{hosts: map[string]string{"a": ip1, "b": ip1, "off": ip1, "other": "203.0.113.200", "name": "de.example"}, connected: true,
		denyWrite: map[string]bool{}, banned: map[string]string{}, noNet: map[string]bool{}, ran: map[string]int{},
		probes: []hub.ProbeStatus{
			{ID: "home", Name: "Дом", Online: true, Internet: true, Labels: map[string]string{"country": "ru"}},
			{ID: "mobile", Name: "МТС", Online: true, Internet: true, Exit: &hub.ExitView{Country: "RU"}},
			{ID: "de", Name: "DE", Online: true, Internet: true, Labels: map[string]string{"country": "de"}},
			{ID: "node", Name: "DE-1", Online: true, Internet: true, Labels: map[string]string{"country": "ru"}},
		}}
	srv := httptest.NewServer(w.panel())
	t.Cleanup(srv.Close)
	a := newApp(t, Options{DatabaseURL: pgtest.URL(t), DataDir: t.TempDir()})
	t.Cleanup(func() { a.Store.Close() })
	a.bans.run = w.run
	a.bans.sleep = func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil }
	a.fo.probes = func() []hub.ProbeStatus { return w.probes }
	a.fo.notify = func(_ context.Context, n notify.FailoverNotice) error {
		w.set(func() { w.sent = append(w.sent, n) })
		return nil
	}
	ctx := context.Background()
	if err := a.SaveSettings(ctx, hub.Config{Remnawave: &hub.Remnawave{URL: srv.URL, Token: "t"}}); err != nil {
		t.Fatal(err)
	}
	a.refreshRemnawave(ctx)
	if err := a.SetFailoverSettings(ctx, failover.Settings{Pools: []failover.Pool{{Node: "n1", Enabled: true, IPs: []string{ip1, ip2, ip3}}}}); err != nil {
		t.Fatal(err)
	}
	return a, w
}

// tick makes every address due and runs the loop once, to the end.
func tick(t *testing.T, a *App) {
	t.Helper()
	due(a, ip1, ip2, ip3)
	run(t, a)
}

func due(a *App, ips ...string) {
	a.fo.mu.Lock()
	defer a.fo.mu.Unlock()
	for _, ip := range ips {
		if st, ok := a.fo.st.IPs[ip]; ok {
			st.LastRun = time.Time{}
			a.fo.st.IPs[ip] = st
		}
	}
}

// age makes what was seen an hour older.
func age(a *App) {
	a.fo.mu.Lock()
	defer a.fo.mu.Unlock()
	for ip, st := range a.fo.st.IPs {
		st.Since, st.LastRun = st.Since.Add(-time.Hour), st.LastRun.Add(-time.Hour)
		a.fo.st.IPs[ip] = st
	}
}

func run(t *testing.T, a *App) {
	t.Helper()
	a.fo.mu.Lock()
	a.fo.hostsAt = time.Time{}
	a.fo.mu.Unlock()
	if err := a.runDueFailover(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	idle(t, a)
}

func idle(t *testing.T, a *App) {
	t.Helper()
	if !eventually(20*time.Second, func() bool {
		a.fo.mu.Lock()
		defer a.fo.mu.Unlock()
		return len(a.fo.running) == 0
	}) {
		t.Fatal("the run did not end")
	}
}

// release forgets that an address was put in place a moment ago.
func release(a *App) {
	a.fo.mu.Lock()
	clear(a.fo.st.Placed)
	a.fo.mu.Unlock()
}

// The whole story: a banned address is replaced in every host that carries
// it, and in no other, by the next one that gets through from Russia; when
// none does nothing moves and it is said once; an address that opens up again
// becomes a spare.
func TestFailover(t *testing.T) {
	a, w := foApp(t)
	tick(t, a)
	if len(w.patches) != 0 || w.kinds() != "" {
		t.Fatalf("all is well, yet: %v %s", w.patches, w.kinds())
	}
	v, err := a.Failover(context.Background())
	if err != nil || len(v.Nodes) != 1 || v.Error != "" {
		t.Fatalf("%+v %v", v, err)
	}
	// Measured by the two in Russia: not from abroad, not by the node itself.
	if n := v.Nodes[0]; len(n.IPs) != 3 || len(n.IPs[0].Hosts) != 3 || len(n.IPs[1].Hosts) != 0 || n.IPs[0].Verdict != bans.VerdictOpen ||
		len(n.IPs[0].Points) != 2 || n.Check == nil || n.Check.SNI != "front.example" || n.Check.Mode != checks.ReachTLS || n.Note != "" {
		t.Fatalf("%+v", n)
	}

	// One point of two is not most.
	w.set(func() { w.banned["mobile "+ip1] = bans.Blackhole })
	tick(t, a)
	if len(w.patches) != 0 {
		t.Fatalf("moved with one point still getting through: %v", w.patches)
	}

	// Banned for both, and the next in line is banned as well.
	w.set(func() { w.banned["home "+ip1] = bans.DPI; w.banned[ip2] = bans.Blackhole })
	tick(t, a)
	if w.hosts["a"] != ip3 || w.hosts["b"] != ip3 || w.hosts["off"] != ip3 || w.hosts["other"] != "203.0.113.200" || w.hosts["name"] != "de.example" {
		t.Fatalf("hosts: %v", w.hosts)
	}
	if w.kinds() != "switched" {
		t.Fatalf("sent: %s", w.kinds())
	}
	if n := w.sent[0]; n.Node != "DE-1" || n.From != ip1 || n.To != ip3 || len(n.Hosts) != 3 || n.Alive != 0 || len(n.Points) != 2 {
		t.Fatalf("%+v", n)
	}

	// The last one goes too. Right after a switch nothing moves again, then
	// the admin is told once that there is nowhere to go.
	w.set(func() { w.banned[ip3] = bans.Blackhole })
	tick(t, a)
	if w.kinds() != "switched" {
		t.Fatalf("within the hold: %s", w.kinds())
	}
	release(a)
	tick(t, a)
	tick(t, a)
	if w.kinds() != "switched stuck" || w.hosts["a"] != ip3 {
		t.Fatalf("no spare left: %s, %v", w.kinds(), w.hosts)
	}

	// The first is unbanned: it is a spare like any other, and takes over.
	w.set(func() { delete(w.banned, "mobile "+ip1); delete(w.banned, "home "+ip1) })
	tick(t, a)
	if w.kinds() != "switched stuck switched" || w.hosts["a"] != ip1 {
		t.Fatalf("after an unban: %s, %v", w.kinds(), w.hosts)
	}
	v, _ = a.Failover(context.Background())
	if len(v.History) != 3 || v.History[0].To != ip1 || v.History[1].Kind != failoverStuck {
		t.Fatalf("history: %+v", v.History)
	}
}

// What looks like a ban but is not: points that lost their own internet, a
// server that was rebooting, a node switched off on the panel, a pause.
func TestFailoverNotABan(t *testing.T) {
	a, w := foApp(t)
	tick(t, a)
	still := func(what string) {
		t.Helper()
		tick(t, a)
		if len(w.patches) != 0 || w.kinds() != "" {
			t.Fatalf("%s: %v %s", what, w.patches, w.kinds())
		}
	}
	w.set(func() { w.noNet["home"], w.noNet["mobile"] = true, true })
	still("no internet at the points")
	if v, _ := a.Failover(context.Background()); v.Nodes[0].IPs[0].Verdict != bans.VerdictUnknown {
		t.Fatalf("verdict without points: %s", v.Nodes[0].IPs[0].Verdict)
	}
	w.set(func() { clear(w.noNet) })

	// Everything fails, and by the time the spares are asked the server is back.
	w.set(func() {
		w.banned[ip1], w.banned[ip2], w.banned[ip3] = bans.Blackhole, bans.Blackhole, bans.Blackhole
		start := w.ran[ip1]
		w.after = func(string) {
			if w.ran[ip1] > start+4 { // a run and its confirmation, two attempts each
				clear(w.banned)
			}
		}
	})
	still("a reboot")
	w.set(func() { w.after = nil; clear(w.banned) })

	w.set(func() { w.banned[ip1] = bans.Blackhole; w.disabled = true })
	a.refreshRemnawave(context.Background())
	still("a disabled node")
	w.set(func() { w.disabled = false })
	a.refreshRemnawave(context.Background())

	set, _ := a.FailoverSettings(context.Background())
	set.Paused = true
	if err := a.SetFailoverSettings(context.Background(), set); err != nil {
		t.Fatal(err)
	}
	still("a pause")
	set.Paused, set.Pools[0].Enabled = false, false
	if err := a.SetFailoverSettings(context.Background(), set); err != nil {
		t.Fatal(err)
	}
	still("a node that is off here")
}

// The panel in the way: a host it does not change is reported and tried
// again, a list it does not give stops everything, and is told of when it
// lasts.
func TestFailoverPanelErrors(t *testing.T) {
	a, w := foApp(t)
	tick(t, a)
	w.set(func() {
		w.banned[ip1] = bans.Blackhole
		w.denyWrite["a"], w.denyWrite["b"], w.denyWrite["off"] = true, true, true
	})
	tick(t, a)
	tick(t, a)
	if w.kinds() != "failed" || !strings.Contains(w.sent[0].Error, "HTTP 403") {
		t.Fatalf("refused: %s %+v", w.kinds(), w.sent)
	}
	w.set(func() { delete(w.denyWrite, "a") })
	tick(t, a)
	if w.hosts["a"] != ip2 || w.hosts["b"] != ip1 || w.kinds() != "failed switched" || w.sent[1].Error == "" {
		t.Fatalf("half taken: %v %s", w.hosts, w.kinds())
	}
	w.set(func() { clear(w.denyWrite) })
	tick(t, a)
	if w.hosts["b"] != ip2 || w.hosts["off"] != ip2 {
		t.Fatalf("the rest did not follow: %v", w.hosts)
	}

	w.set(func() { w.denyList = true; w.sent = nil })
	tick(t, a)
	if w.kinds() != "" {
		t.Fatalf("a passing error was reported: %s", w.kinds())
	}
	a.fo.mu.Lock()
	a.fo.badSince = time.Now().Add(-time.Hour)
	a.fo.mu.Unlock()
	tick(t, a)
	tick(t, a)
	if v, _ := a.Failover(context.Background()); w.kinds() != "panel" || !strings.Contains(v.Error, "403") {
		t.Fatalf("%s, shown %q", w.kinds(), v.Error)
	}
}

// The state outlives a restart: what was reported is not reported again.
func TestFailoverSurvivesRestart(t *testing.T) {
	a, w := foApp(t)
	w.set(func() {
		w.connected = false
		w.banned[ip1], w.banned[ip2], w.banned[ip3] = bans.Blackhole, bans.Blackhole, bans.Blackhole
	})
	a.refreshRemnawave(context.Background())
	tick(t, a)
	if w.kinds() != "down" {
		t.Fatalf("a dead server: %s", w.kinds())
	}
	a.fo.mu.Lock()
	a.fo.loaded, a.fo.st = false, failoverState{}
	a.fo.mu.Unlock()
	tick(t, a)
	if w.kinds() != "down" {
		t.Fatalf("told again: %s", w.kinds())
	}
	age(a)
	tick(t, a)
	// The server is back. Its spares are not due yet and still look banned:
	// that is the outage, not a ban.
	w.set(func() { w.connected = true; clear(w.banned) })
	a.refreshRemnawave(context.Background())
	due(a, ip1)
	run(t, a)
	if w.kinds() != "down recovered" {
		t.Fatalf("back: %s", w.kinds())
	}
	tick(t, a)
	age(a)
	w.set(func() { w.banned[ip2], w.banned[ip3] = bans.Blackhole, bans.Blackhole })
	tick(t, a)
	if w.kinds() != "down recovered" {
		t.Fatalf("spares seen banned for the first time: %s", w.kinds())
	}
	age(a)
	tick(t, a)
	tick(t, a)
	if w.kinds() != "down recovered spares_out" {
		t.Fatalf("no spares: %s", w.kinds())
	}
}

// By hand: any address of the list, whatever was measured, and nothing else.
func TestFailoverByHand(t *testing.T) {
	a, w := foApp(t)
	ctx := context.Background()
	hosts, err := a.SwitchFailover(ctx, "n1", ip1, ip2)
	if err != nil || len(hosts) != 3 || w.hosts["a"] != ip2 || w.kinds() != "" {
		t.Fatalf("%v %v %v", hosts, err, w.hosts)
	}
	for _, c := range [][3]string{{"n1", ip1, ip3}, {"n1", ip2, "192.0.2.1"}, {"n1", ip2, ip2}, {"n2", ip2, ip3}} {
		if _, err := a.SwitchFailover(ctx, c[0], c[1], c[2]); err == nil {
			t.Errorf("%v was done", c)
		}
	}
	if w.hosts["a"] != ip2 {
		t.Fatalf("%v", w.hosts)
	}
}

// Every node gets its turn, however many there are and wherever it stands in
// the list: one with nothing due takes no place, and the one whose address in
// use has waited longest goes first.
func TestFailoverManyNodes(t *testing.T) {
	a, w := foApp(t)
	const count = 3 * failoverParallel
	base := (*a.nodes.Load())[0]
	var nodes []remnawave.Node
	set := failover.Settings{Pools: []failover.Pool{}}
	var ips []string
	for i := range count {
		n := base
		n.UUID, n.Name = fmt.Sprintf("m%d", i), fmt.Sprintf("M-%d", i)
		ip := fmt.Sprintf("192.0.2.%d", i+1)
		nodes, ips = append(nodes, n), append(ips, ip)
		w.set(func() { w.hosts[n.UUID] = ip })
		set.Pools = append(set.Pools, failover.Pool{Node: n.UUID, Enabled: true, IPs: []string{ip}})
	}
	// Nodes that cannot be checked are due for ever and must not be in the way.
	for i := range failoverParallel {
		set.Pools = slices.Insert(set.Pools, 0, failover.Pool{Node: fmt.Sprintf("gone%d", i), Enabled: true, IPs: []string{fmt.Sprintf("192.0.2.%d", 100+i)}})
	}
	a.nodes.Store(&nodes)
	ctx := context.Background()
	if err := a.SetFailoverSettings(ctx, set); err != nil {
		t.Fatal(err)
	}
	for range count / failoverParallel {
		run(t, a)
	}
	for _, ip := range ips {
		if w.ran[ip] != 1 {
			t.Fatalf("%s was checked %d times: %v", ip, w.ran[ip], w.ran)
		}
	}
	if v, _ := a.Failover(ctx); !slices.ContainsFunc(v.Nodes, func(n FailoverNode) bool { return n.UUID == "gone0" && n.Note == noteNoNode }) {
		t.Fatal("a node that is not on the panel is not said to be")
	}

	// All are due, the last ones for longest.
	a.fo.mu.Lock()
	for i, ip := range ips {
		st := a.fo.st.IPs[ip]
		st.LastRun = time.Now().Add(-time.Hour - time.Duration(i)*time.Minute)
		a.fo.st.IPs[ip] = st
	}
	a.fo.mu.Unlock()
	run(t, a)
	for i, ip := range ips {
		want := 1
		if i >= count-failoverParallel {
			want = 2
		}
		if w.ran[ip] != want {
			t.Fatalf("%s was checked %d times, not %d: %v", ip, w.ran[ip], want, w.ran)
		}
	}
}
