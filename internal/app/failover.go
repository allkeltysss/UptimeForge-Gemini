package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/bans"
	"github.com/wh3r3ar3you/uptimeforge/internal/failover"
	"github.com/wh3r3ar3you/uptimeforge/internal/hub"
	"github.com/wh3r3ar3you/uptimeforge/internal/notify"
	"github.com/wh3r3ar3you/uptimeforge/internal/remnawave"
)

// Both are settings, not tables: the fork adds no migrations of its own,
// since the schema version is a migration's place in upstream's list.
const (
	failoverKey      = "ip_failover"
	failoverStateKey = "ip_failover_state"
)

const (
	failoverHistory = 200
	// failoverHold is how long an address put into the hosts stays there
	// whatever is measured, so a flapping point cannot swap them in circles.
	failoverHold     = 10 * time.Minute
	failoverParallel = 4
	// failoverPanelGrace is how long the panel may refuse its hosts before
	// that is reported: nothing is protected meanwhile.
	failoverPanelGrace = 10 * time.Minute
)

// FailoverIP is what the last run saw of one address.
type FailoverIP struct {
	Verdict string       `json:"verdict"`
	Since   time.Time    `json:"since,omitzero"`
	LastRun time.Time    `json:"last_run,omitzero"`
	Points  []bans.Point `json:"points"`
}

// Event kinds of FailoverEvent.
const (
	failoverSwitched  = "switched"   // a banned address was replaced
	failoverManual    = "manual"     // replaced by hand
	failoverStuck     = "stuck"      // banned, and no spare gets through
	failoverDown      = "down"       // nothing answers and the panel lost the node: the server
	failoverFailed    = "failed"     // the panel did not take the change
	failoverRecovered = "recovered"  // a stuck address gets through again
	failoverSparesOut = "spares_out" // the address in use is fine, every spare is banned
	failoverPanel     = "panel"      // the panel does not show its hosts
)

// FailoverEvent is one line of the history.
type FailoverEvent struct {
	At    time.Time `json:"at"`
	Node  string    `json:"node"`
	Name  string    `json:"name"`
	Kind  string    `json:"kind"`
	From  string    `json:"from,omitempty"`
	To    string    `json:"to,omitempty"`
	Hosts []string  `json:"hosts,omitempty"`
	Error string    `json:"error,omitempty"`
}

type failoverState struct {
	IPs     map[string]FailoverIP `json:"ips"`              // by address
	Placed  map[string]time.Time  `json:"placed,omitempty"` // when an address was put into the hosts
	Problem map[string]string     `json:"problem,omitempty"`
	Low     map[string]bool       `json:"low,omitempty"` // nodes reported as out of spares
	History []FailoverEvent       `json:"history,omitempty"`
}

type failoverRun struct {
	mu      sync.Mutex
	loaded  bool
	st      failoverState
	notes   map[string]string // node -> why it is not checked (see FailoverNode.Note)
	running map[string]bool   // nodes at work
	wake    chan struct{}     // a run has ended: its place is free

	hosts     []remnawave.Host
	hostsAt   time.Time
	hostsErr  string
	badSince  time.Time
	badTold   bool
	hostsLock sync.Mutex // one read of the panel at a time

	saveLock sync.Mutex
	setLock  sync.Mutex
	// Tests stand in for these.
	notify func(context.Context, notify.FailoverNotice) error
	probes func() []hub.ProbeStatus
}

// FailoverSettings reads the feature's settings.
func (a *App) FailoverSettings(ctx context.Context) (failover.Settings, error) {
	s := failover.Settings{Pools: []failover.Pool{}}
	_, err := a.Store.GetSetting(ctx, failoverKey, &s)
	return s, err
}

// SetFailoverSettings saves the settings and forgets the addresses they no
// longer list; a new one is due at once.
func (a *App) SetFailoverSettings(ctx context.Context, s failover.Settings) error {
	if err := s.Normalize(); err != nil {
		return invalid(err)
	}
	r := &a.fo
	r.setLock.Lock()
	defer r.setLock.Unlock()
	if err := a.Store.PutSetting(ctx, failoverKey, s); err != nil {
		return err
	}
	listed, nodes := map[string]bool{}, map[string]bool{}
	for _, p := range s.Pools {
		nodes[p.Node] = true
		for _, ip := range p.IPs {
			listed[ip] = true
		}
	}
	r.mu.Lock()
	err := a.loadFailover(ctx)
	if err == nil {
		maps.DeleteFunc(r.st.IPs, func(ip string, _ FailoverIP) bool { return !listed[ip] })
		maps.DeleteFunc(r.st.Placed, func(ip string, _ time.Time) bool { return !listed[ip] })
		maps.DeleteFunc(r.st.Problem, func(ip string, _ string) bool { return !listed[ip] })
		maps.DeleteFunc(r.st.Low, func(n string, _ bool) bool { return !nodes[n] })
		clear(r.notes) // the next run says it anew
	}
	r.mu.Unlock()
	if err == nil {
		a.saveFailover(ctx)
	}
	return err
}

// loadFailover reads the stored state once. Caller holds a.fo.mu.
func (a *App) loadFailover(ctx context.Context) error {
	r := &a.fo
	if r.loaded {
		return nil
	}
	var st failoverState
	if _, err := a.Store.GetSetting(ctx, failoverStateKey, &st); err != nil {
		return err
	}
	if st.IPs == nil {
		st.IPs = map[string]FailoverIP{}
	}
	if st.Placed == nil {
		st.Placed = map[string]time.Time{}
	}
	if st.Problem == nil {
		st.Problem = map[string]string{}
	}
	if st.Low == nil {
		st.Low = map[string]bool{}
	}
	r.st, r.loaded = st, true
	r.notes, r.running = map[string]string{}, map[string]bool{}
	return nil
}

func (a *App) saveFailover(ctx context.Context) {
	r := &a.fo
	r.saveLock.Lock()
	defer r.saveLock.Unlock()
	r.mu.Lock()
	st := failoverState{IPs: maps.Clone(r.st.IPs), Placed: maps.Clone(r.st.Placed), Problem: maps.Clone(r.st.Problem),
		Low: maps.Clone(r.st.Low), History: slices.Clone(r.st.History)}
	r.mu.Unlock()
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := a.Store.PutSetting(sctx, failoverStateKey, st); err != nil {
		a.Log.Warn("ip failover: store the state", "err", err)
	}
}

// panelClient is the configured panel, nil when there is none.
func (a *App) panelClient() *remnawave.Client {
	cfg := a.Hub.Config()
	if cfg.Remnawave == nil {
		return nil
	}
	c := remnawave.New(cfg.Remnawave.URL, cfg.Remnawave.Token)
	c.Headers, c.TZ = cfg.Remnawave.Headers, cfg.Timezone
	return c
}

var errNoPanel = invalid(errors.New("Remnawave is not configured"))

// failoverHosts are the panel's hosts, no older than maxAge.
func (a *App) failoverHosts(ctx context.Context, maxAge time.Duration) ([]remnawave.Host, error) {
	r := &a.fo
	r.hostsLock.Lock()
	defer r.hostsLock.Unlock()
	r.mu.Lock()
	if maxAge > 0 && time.Since(r.hostsAt) < maxAge {
		defer r.mu.Unlock()
		if r.hostsErr != "" {
			return nil, errors.New(r.hostsErr)
		}
		return r.hosts, nil
	}
	r.mu.Unlock()
	c := a.panelClient()
	if c == nil {
		return nil, errNoPanel
	}
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	hosts, err := c.Hosts(hctx)
	if err != nil && ctx.Err() != nil {
		return nil, err // the caller left; it says nothing of the panel
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hostsAt = time.Now()
	if err != nil {
		r.hostsErr = err.Error()
		if r.badSince.IsZero() {
			r.badSince = r.hostsAt
		}
		return nil, err
	}
	r.hosts, r.hostsErr, r.badSince, r.badTold = hosts, "", time.Time{}, false
	return hosts, nil
}

func (a *App) failoverProbes() []hub.ProbeStatus {
	if a.fo.probes != nil {
		return a.fo.probes()
	}
	return a.Hub.Snapshot().Probes
}

// FailoverPoint is a probe that measures, or could.
type FailoverPoint struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Usable bool   `json:"usable"` // online, with internet, on its own operator
}

// failoverPoints are the points of probes that measure the addresses of node
// (nil: of any): the chosen ones, or every one in Russia that is not a VPN
// node itself (a datacenter is filtered less than the users are). A node's own
// server never measures it: it reaches itself whatever is banned.
func failoverPoints(set *failover.Settings, probes []hub.ProbeStatus, refs []hub.NodeRef, node string) []FailoverPoint {
	out := []FailoverPoint{}
	for _, p := range probes {
		if len(set.Probes) > 0 {
			if !slices.Contains(set.Probes, p.ID) {
				continue
			}
		} else if !inRussia(p) || slices.ContainsFunc(refs, func(n hub.NodeRef) bool { return hub.IsNodeProbe(p.Ref(), n) }) {
			continue
		}
		if slices.ContainsFunc(refs, func(n hub.NodeRef) bool { return n.ID == node && hub.IsNodeProbe(p.Ref(), n) }) {
			continue
		}
		out = append(out, FailoverPoint{ID: p.ID, Name: p.Name, Usable: p.Online && p.Internet && !p.WrongExit})
	}
	return out
}

func inRussia(p hub.ProbeStatus) bool {
	if c := p.Labels["country"]; c != "" {
		return strings.EqualFold(c, "RU")
	}
	if p.Exit != nil {
		return strings.EqualFold(p.Exit.Country, "RU")
	}
	return p.Network != nil && strings.EqualFold(p.Network.Country, "RU")
}

// panelNode is a node of the last panel poll.
func (a *App) panelNode(uuid string) *remnawave.Node {
	if nodes := a.nodes.Load(); nodes != nil {
		for i := range *nodes {
			if (*nodes)[i].UUID == uuid {
				n := (*nodes)[i]
				return &n
			}
		}
	}
	return nil
}

func (a *App) panelInbounds() map[string]remnawave.Inbound {
	out := map[string]remnawave.Inbound{}
	if nodes := a.nodes.Load(); nodes != nil {
		for _, n := range *nodes {
			for _, in := range n.ConfigProfile.ActiveInbounds {
				out[in.UUID] = in
			}
		}
	}
	return out
}

// pollFailover checks due addresses every 20 s, and when a run has ended.
func (a *App) pollFailover(ctx context.Context) {
	wake := make(chan struct{}, 1)
	a.fo.mu.Lock()
	a.fo.wake = wake
	a.fo.mu.Unlock()
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-wake:
		}
		if err := a.runDueFailover(ctx, time.Now()); err != nil && ctx.Err() == nil {
			a.Log.Warn("ip failover", "err", err)
		}
	}
}

func (a *App) runDueFailover(ctx context.Context, now time.Time) error {
	set, err := a.FailoverSettings(ctx)
	if err != nil {
		return err
	}
	if set.Paused || a.panelClient() == nil || !slices.ContainsFunc(set.Pools, func(p failover.Pool) bool { return p.Enabled && len(p.IPs) > 0 }) {
		return nil
	}
	r := &a.fo
	r.mu.Lock()
	err = a.loadFailover(ctx)
	r.mu.Unlock()
	if err != nil {
		return err
	}
	_, err = a.failoverHosts(ctx, time.Minute)
	a.tellPanel(ctx, now)
	if err != nil {
		return nil // shown on the page, and told above when it lasts
	}
	// Only nodes with something to measure take a place, those that waited
	// longest first: else the top of the list keeps the rest from their turn.
	var jobs []*poolRun
	for _, p := range set.Pools {
		if !p.Enabled {
			continue
		}
		r.mu.Lock()
		busy := r.running[p.Node]
		r.mu.Unlock()
		if busy {
			continue
		}
		if j := a.planPool(ctx, set, p, false); j != nil {
			jobs = append(jobs, j)
		}
	}
	slices.SortStableFunc(jobs, func(x, y *poolRun) int {
		if (len(x.used) > 0) != (len(y.used) > 0) { // addresses in use before spares
			if len(x.used) > 0 {
				return -1
			}
			return 1
		}
		return x.oldest.Compare(y.oldest)
	})
	for _, j := range jobs {
		a.startFailover(ctx, j.pool.Node, false, func() { a.runPool(ctx, j) })
	}
	return nil
}

// tellPanel reports, once, a panel that keeps refusing its hosts.
func (a *App) tellPanel(ctx context.Context, now time.Time) {
	r := &a.fo
	r.mu.Lock()
	tell := !r.badTold && !r.badSince.IsZero() && now.Sub(r.badSince) >= failoverPanelGrace
	msg := r.hostsErr
	r.badTold = r.badTold || tell
	r.mu.Unlock()
	if tell {
		a.failoverEvent(ctx, FailoverEvent{Kind: failoverPanel, Error: msg}, notify.FailoverNotice{})
		a.saveFailover(ctx)
	}
}

// startFailover does run, a node's work, in the background unless the node is
// at work already or, without force, failoverParallel others are.
func (a *App) startFailover(ctx context.Context, node string, force bool, run func()) {
	r := &a.fo
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := a.loadFailover(ctx); err != nil {
		a.Log.Warn("ip failover: read the state", "err", err)
		return
	}
	if r.running[node] || len(r.running) >= failoverParallel && !force {
		return
	}
	r.running[node] = true
	go func() {
		defer func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			delete(r.running, node)
			select {
			case r.wake <- struct{}{}:
			default:
			}
		}()
		run()
	}()
}

// RunFailover measures every address of a node now, in the background, and
// acts on what it finds as a scheduled run does (unless the node is off).
func (a *App) RunFailover(ctx context.Context, node string) error {
	if a.ctx == nil {
		return errors.New("the hub is not running")
	}
	set, err := a.FailoverSettings(ctx)
	if err != nil {
		return err
	}
	p := set.Pool(node)
	if p == nil {
		return ErrNotFound
	}
	a.startFailover(a.ctx, node, true, func() {
		if j := a.planPool(a.ctx, set, *p, true); j != nil {
			a.runPool(a.ctx, j)
		}
	})
	return nil
}

// Notes: why a node's addresses are not checked.
const (
	noteNoNode   = "no_node"   // not on the panel
	noteDisabled = "disabled"  // switched off on the panel
	noteNoCheck  = "no_check"  // nothing says what port to check
	noteNoPoints = "no_points" // no point to measure from
	noteUnused   = "unused"    // no host carries an address of the pool
)

func (a *App) setNote(node, note string) {
	a.fo.mu.Lock()
	defer a.fo.mu.Unlock()
	a.fo.notes[node] = note
}

// hostsOn maps each pool address to the hosts that carry it.
func hostsOn(hosts []remnawave.Host, ips []string) map[string][]remnawave.Host {
	out := map[string][]remnawave.Host{}
	for _, h := range hosts {
		if a := strings.TrimSpace(h.Address); slices.Contains(ips, a) {
			out[a] = append(out[a], h)
		}
	}
	return out
}

func flatHosts(on map[string][]remnawave.Host) []remnawave.Host {
	var out []remnawave.Host
	for _, ip := range slices.Sorted(maps.Keys(on)) {
		out = append(out, on[ip]...)
	}
	return out
}

// poolRun is a node's addresses to measure now, and how.
type poolRun struct {
	set         failover.Settings
	pool        failover.Pool
	node        remnawave.Node
	target      bans.Target
	on          map[string][]remnawave.Host // the hosts by address
	used, spare []string                    // due: in hosts, and not
	oldest      time.Time                   // the longest-ago run among used, else among spare
}

// planPool is a node's due addresses (every one with all), nil when there are
// none or they cannot be checked: the note says why. It measures nothing.
func (a *App) planPool(ctx context.Context, set failover.Settings, p failover.Pool, all bool) *poolRun {
	r := &a.fo
	node := a.panelNode(p.Node)
	switch {
	case node == nil:
		a.setNote(p.Node, noteNoNode)
		return nil
	case node.IsDisabled:
		a.setNote(p.Node, noteDisabled)
		return nil
	}
	hosts, err := a.failoverHosts(ctx, time.Minute)
	if err != nil {
		return nil
	}
	on := hostsOn(hosts, p.IPs)
	target, err := p.Target(flatHosts(on), *node, a.panelInbounds())
	if err != nil {
		a.setNote(p.Node, noteNoCheck)
		return nil
	}
	for _, pt := range failoverPoints(&set, a.failoverProbes(), a.NodeRefs(), node.UUID) {
		if pt.Usable {
			target.Probes = append(target.Probes, pt.ID)
		}
	}
	if len(target.Probes) == 0 {
		a.setNote(p.Node, noteNoPoints)
		return nil
	}
	note := ""
	if len(on) == 0 {
		note = noteUnused
	}
	a.setNote(p.Node, note)

	now := time.Now()
	j := &poolRun{set: set, pool: p, node: *node, target: target, on: on}
	var usedAt, spareAt []time.Time
	r.mu.Lock()
	for _, ip := range p.IPs {
		last := r.st.IPs[ip].LastRun
		if len(on[ip]) > 0 {
			if all || now.Sub(last) >= set.EveryD() {
				j.used, usedAt = append(j.used, ip), append(usedAt, last)
			}
		} else {
			delete(r.st.Problem, ip) // no host carries it any more: nothing is stuck on it
			if all || now.Sub(last) >= set.SpareEveryD() {
				j.spare, spareAt = append(j.spare, ip), append(spareAt, last)
			}
		}
	}
	r.mu.Unlock()
	switch {
	case len(usedAt) > 0:
		j.oldest = slices.MinFunc(usedAt, time.Time.Compare)
	case len(spareAt) > 0:
		j.oldest = slices.MinFunc(spareAt, time.Time.Compare)
	default:
		return nil
	}
	return j
}

// runPool measures what planPool found due and replaces the banned addresses
// that hosts carry.
func (a *App) runPool(ctx context.Context, j *poolRun) {
	r := &a.fo
	set, p, node, target, on, used, spare := j.set, j.pool, j.node, j.target, j.on, j.used, j.spare
	control := set.ControlTarget()
	defer a.saveFailover(ctx)

	got := a.measureIPs(ctx, target, control, append(slices.Clone(used), spare...))
	for _, ip := range spare {
		a.keepIP(ip, got[ip], set.BanAt)
	}
	var again []string
	for _, ip := range used {
		r.mu.Lock()
		was := r.st.IPs[ip].Verdict
		r.mu.Unlock()
		if failover.Judge(got[ip], set.BanAt) == bans.VerdictBanned && was != bans.VerdictBanned {
			again = append(again, ip)
		}
	}
	if len(again) > 0 {
		sleep := a.bans.sleep
		if sleep == nil {
			sleep = sleepCtx
		}
		if !sleep(ctx, set.ConfirmAfterD()) {
			return
		}
		maps.Copy(got, a.measureIPs(ctx, target, control, again))
	}
	if ctx.Err() != nil {
		return // cut short: the points that did not answer are no verdict
	}
	for _, ip := range used {
		verdict := a.keepIP(ip, got[ip], set.BanAt)
		switch verdict {
		case bans.VerdictBanned:
			a.rescue(ctx, set, p, node, target, ip, on)
		case bans.VerdictOpen, bans.VerdictPartial:
			r.mu.Lock()
			problem := r.st.Problem[ip]
			delete(r.st.Problem, ip)
			r.mu.Unlock()
			if problem != "" {
				a.failoverEvent(ctx, FailoverEvent{Node: p.Node, Name: node.Name, Kind: failoverRecovered, From: ip}, notify.FailoverNotice{Points: banPoints(got[ip])})
			}
		}
	}
	a.checkSpares(ctx, p, node)
}

// measureIPs runs the reach check of target against each address. A point
// that got through to none of them is asked for a site that is never blocked
// (control): a dead mobile proxy or a home line that is out has no vote.
func (a *App) measureIPs(ctx context.Context, target bans.Target, control bans.Target, ips []string) map[string][]bans.Point {
	out := make(map[string][]bans.Point, len(ips))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, failoverParallel)
	for _, ip := range ips {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			t := target
			t.Address = ip
			pts := a.measure(ctx, BanSettings{}, t)
			failover.Settle(pts)
			mu.Lock()
			out[ip] = pts
			mu.Unlock()
		})
	}
	wg.Wait()
	if control.Probes = failover.Suspects(out); len(control.Probes) == 0 || ctx.Err() != nil {
		return out
	}
	for _, c := range a.measure(ctx, BanSettings{}, control) {
		if c.State != bans.Open {
			failover.Discard(out, c.Probe, "the point does not reach "+control.Key()+" either")
		}
	}
	return out
}

// keepIP records an address's run and returns its verdict.
func (a *App) keepIP(ip string, pts []bans.Point, banAt string) string {
	r := &a.fo
	r.mu.Lock()
	defer r.mu.Unlock()
	prev, had := r.st.IPs[ip]
	bans.Carry(prev.Points, pts)
	now := time.Now().UTC()
	st := FailoverIP{Verdict: failover.Judge(pts, banAt), Since: now, LastRun: now, Points: pts}
	if had && prev.Verdict == st.Verdict {
		st.Since = prev.Since
	}
	r.st.IPs[ip] = st
	return st.Verdict
}

// rescue replaces a banned address in the hosts that carry it with the next
// one that gets through right now.
func (a *App) rescue(ctx context.Context, set failover.Settings, p failover.Pool, node remnawave.Node, target bans.Target, ip string, on map[string][]remnawave.Host) {
	r := &a.fo
	r.mu.Lock()
	held := time.Since(r.st.Placed[ip]) < failoverHold
	r.mu.Unlock()
	if held || !p.Enabled || set.Paused {
		return
	}
	used := map[string]bool{}
	for x := range on {
		used[x] = true
	}
	order := failover.Order(p.IPs, ip, used)
	// The panel took only some of the hosts last time: the rest follow them.
	r.mu.Lock()
	for _, ev := range slices.Backward(r.st.History) {
		if ev.Kind == failoverSwitched && ev.From == ip {
			if i := slices.Index(order, ev.To); ev.Error != "" && used[ev.To] && i >= 0 {
				order = slices.Insert(slices.Delete(order, i, i+1), 0, ev.To)
			}
			break
		}
	}
	r.mu.Unlock()
	// The banned one is measured along with its spares: a server that was
	// rebooting a minute ago answers on all of them now, and nothing moves.
	got := a.measureIPs(ctx, target, set.ControlTarget(), append(slices.Clone(order), ip))
	if ctx.Err() != nil {
		return
	}
	for x, v := range got {
		a.keepIP(x, v, set.BanAt)
	}
	pts := got[ip]
	if failover.Judge(pts, set.BanAt) != bans.VerdictBanned {
		return
	}
	ev := FailoverEvent{Node: p.Node, Name: node.Name, From: ip}
	n := notify.FailoverNotice{Points: banPoints(pts), Spares: len(order)}
	to := failover.Pick(order, got, pts, set.BanAt)
	if to == "" {
		ev.Kind = failoverStuck
		if !node.IsConnected {
			ev.Kind = failoverDown
		}
		a.failoverProblem(ctx, ev, n)
		return
	}
	// Minutes went by since the settings were read: a node switched off or an
	// address taken out meanwhile stays as the admin left it.
	if cur, err := a.FailoverSettings(ctx); err != nil || cur.Paused || cur.Pool(p.Node) == nil || !cur.Pool(p.Node).Enabled || !slices.Contains(cur.Pool(p.Node).IPs, to) {
		return
	}
	names, err := a.moveHosts(ctx, ip, to)
	if err != nil {
		ev.Error = err.Error()
	}
	if len(names) == 0 {
		if err == nil {
			return // somebody moved them already
		}
		ev.Kind = failoverFailed
		a.failoverProblem(ctx, ev, n)
		return
	}
	ev.Kind, ev.To, ev.Hosts = failoverSwitched, to, names
	r.mu.Lock()
	delete(r.st.Problem, ip)
	r.st.Placed[to] = time.Now().UTC()
	r.mu.Unlock()
	on[to] = append(on[to], on[ip]...) // the next banned address prefers a free spare
	delete(on, ip)
	for _, x := range order {
		if v := failover.Judge(got[x], set.BanAt); x != to && (v == bans.VerdictOpen || v == bans.VerdictPartial) {
			n.Alive++
		}
	}
	if n.Alive == 0 { // the message says so: checkSpares need not
		r.mu.Lock()
		r.st.Low[p.Node] = true
		r.mu.Unlock()
	}
	a.Log.Info("ip failover: a banned address was replaced", "node", node.Name, "from", ip, "to", to, "hosts", strings.Join(names, ", "))
	a.failoverEvent(ctx, ev, n)
}

// moveHosts points every host on from at to and names those that moved. The
// hosts are read again first; one failure does not stop the rest, and what is
// left is tried again on the next run.
func (a *App) moveHosts(ctx context.Context, from, to string) ([]string, error) {
	hosts, err := a.failoverHosts(ctx, 0)
	if err != nil {
		return nil, err
	}
	c := a.panelClient()
	if c == nil {
		return nil, errNoPanel
	}
	var names []string
	var errs []error
	for _, h := range hostsOn(hosts, []string{from})[from] {
		pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := c.SetHostAddress(pctx, h.UUID, to)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", h.Remark, err))
			continue
		}
		names = append(names, h.Remark)
	}
	if len(names) > 0 {
		_, _ = a.failoverHosts(ctx, 0) // the page and the next run see them moved
	}
	return names, errors.Join(errs...)
}

// SwitchFailover moves a node's hosts from one address of its pool to
// another by hand, measured or not.
func (a *App) SwitchFailover(ctx context.Context, node, from, to string) ([]string, error) {
	set, err := a.FailoverSettings(ctx)
	if err != nil {
		return nil, err
	}
	p := set.Pool(node)
	if p == nil {
		return nil, ErrNotFound
	}
	if from == to || !slices.Contains(p.IPs, from) || !slices.Contains(p.IPs, to) {
		return nil, invalid(errors.New("both addresses must be in the node's list"))
	}
	r := &a.fo
	r.mu.Lock()
	err = a.loadFailover(ctx)
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	names, err := a.moveHosts(ctx, from, to)
	if len(names) == 0 {
		if err == nil {
			err = invalid(fmt.Errorf("no host carries %s", from))
		}
		return nil, err
	}
	ev := FailoverEvent{Node: node, Kind: failoverManual, From: from, To: to, Hosts: names}
	if n := a.panelNode(node); n != nil {
		ev.Name = n.Name
	}
	if err != nil {
		ev.Error = err.Error()
	}
	r.mu.Lock()
	delete(r.st.Problem, from)
	r.st.Placed[to] = time.Now().UTC()
	r.mu.Unlock()
	a.failoverHistory(ev)
	a.saveFailover(ctx)
	return names, err
}

// checkSpares reports, once, a node whose address in use is fine while every
// spare is banned: the next ban would have nowhere to go. A spare counts when
// it was seen banned failoverHold after the first time and after the address
// in use began to work: one that failed while the server was away says nothing.
func (a *App) checkSpares(ctx context.Context, p failover.Pool, node remnawave.Node) {
	r := &a.fo
	r.mu.Lock()
	hosts := hostsOn(r.hosts, p.IPs)
	usedOK := len(hosts) > 0
	var since time.Time // all the addresses in use work since then
	for ip := range hosts {
		st := r.st.IPs[ip]
		usedOK = usedOK && (st.Verdict == bans.VerdictOpen || st.Verdict == bans.VerdictPartial)
		if st.Since.After(since) {
			since = st.Since
		}
	}
	spares, banned, sure := 0, 0, 0
	for _, ip := range p.IPs {
		if len(hosts[ip]) > 0 {
			continue
		}
		spares++
		if st := r.st.IPs[ip]; st.Verdict == bans.VerdictBanned {
			banned++
			if st.LastRun.Sub(st.Since) >= failoverHold && st.LastRun.Sub(since) >= failoverHold {
				sure++
			}
		}
	}
	tell := spares > 0 && sure == spares && usedOK && p.Enabled && !r.st.Low[p.Node]
	if tell {
		r.st.Low[p.Node] = true
	} else if banned < spares {
		delete(r.st.Low, p.Node)
	}
	r.mu.Unlock()
	if tell {
		a.failoverEvent(ctx, FailoverEvent{Node: p.Node, Name: node.Name, Kind: failoverSparesOut}, notify.FailoverNotice{Spares: spares})
	}
}

// failoverProblem reports a problem with an address once, until it is over
// or becomes another one.
func (a *App) failoverProblem(ctx context.Context, ev FailoverEvent, n notify.FailoverNotice) {
	r := &a.fo
	r.mu.Lock()
	known := r.st.Problem[ev.From] == ev.Kind
	r.st.Problem[ev.From] = ev.Kind
	r.mu.Unlock()
	if !known {
		a.Log.Warn("ip failover: a banned address was not replaced", "node", ev.Name, "ip", ev.From, "why", ev.Kind, "err", ev.Error)
		a.failoverEvent(ctx, ev, n)
	}
}

func (a *App) failoverHistory(ev FailoverEvent) FailoverEvent {
	r := &a.fo
	r.mu.Lock()
	defer r.mu.Unlock()
	ev.At = time.Now().UTC()
	r.st.History = append(r.st.History, ev)
	if x := len(r.st.History) - failoverHistory; x > 0 {
		r.st.History = slices.Clone(r.st.History[x:])
	}
	return ev
}

// failoverEvent puts ev into the history and sends it; n adds what only the
// message shows.
func (a *App) failoverEvent(ctx context.Context, ev FailoverEvent, n notify.FailoverNotice) {
	ev = a.failoverHistory(ev)
	n.Kind, n.Node, n.From, n.To, n.Hosts, n.Error, n.At = ev.Kind, ev.Name, ev.From, ev.To, ev.Hosts, ev.Error, ev.At
	send := a.fo.notify
	if send == nil {
		a.mu.Lock()
		tg := a.tg
		a.mu.Unlock()
		if tg == nil {
			return
		}
		send = tg.NotifyFailover
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := send(sctx, n); err != nil {
		a.Log.Warn("ip failover: send", "err", err)
	}
}

// FailoverHost is a host as the page shows it.
type FailoverHost struct {
	UUID     string `json:"uuid"`
	Remark   string `json:"remark"`
	Port     int    `json:"port"`
	Disabled bool   `json:"disabled,omitempty"`
}

// FailoverRow is one address of a node's pool.
type FailoverRow struct {
	IP    string         `json:"ip"`
	Hosts []FailoverHost `json:"hosts"`
	FailoverIP
}

// FailoverCheck is how a node's addresses are measured.
type FailoverCheck struct {
	Mode string `json:"mode"`
	Port int    `json:"port"`
	SNI  string `json:"sni,omitempty"`
}

// FailoverNode is a panel node with its pool.
type FailoverNode struct {
	UUID      string             `json:"uuid"`
	Name      string             `json:"name"`
	Address   string             `json:"address"`
	Country   string             `json:"country,omitempty"`
	Connected bool               `json:"connected"`
	Disabled  bool               `json:"disabled,omitempty"`
	PanelIPs  []remnawave.NodeIP `json:"panel_ips"` // what the panel lists, to fill the pool from
	Pool      *failover.Pool     `json:"pool,omitempty"`
	Check     *FailoverCheck     `json:"check,omitempty"`
	Note      string             `json:"note,omitempty"`
	Running   bool               `json:"running,omitempty"`
	IPs       []FailoverRow      `json:"ips"`
	Points    []FailoverPoint    `json:"points"`
}

// FailoverView is the page.
type FailoverView struct {
	Configured bool              `json:"configured"` // a panel is connected
	Error      string            `json:"error,omitempty"`
	Settings   failover.Settings `json:"settings"`
	Points     []FailoverPoint   `json:"points"`
	Nodes      []FailoverNode    `json:"nodes"`
	History    []FailoverEvent   `json:"history"` // the newest first
}

func (a *App) Failover(ctx context.Context) (FailoverView, error) {
	set, err := a.FailoverSettings(ctx)
	if err != nil {
		return FailoverView{}, err
	}
	probes, refs := a.failoverProbes(), a.NodeRefs()
	v := FailoverView{Configured: a.panelClient() != nil, Settings: set, Points: failoverPoints(&set, probes, refs, ""), Nodes: []FailoverNode{}, History: []FailoverEvent{}}
	var hosts []remnawave.Host
	if v.Configured {
		if hosts, err = a.failoverHosts(ctx, time.Minute); err != nil {
			v.Error = err.Error()
		}
	}
	inbounds := a.panelInbounds()
	r := &a.fo
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := a.loadFailover(ctx); err != nil {
		return v, err
	}
	for i := len(r.st.History) - 1; i >= 0; i-- {
		v.History = append(v.History, r.st.History[i])
	}
	row := func(n remnawave.Node, note string) FailoverNode {
		row := FailoverNode{UUID: n.UUID, Name: n.Name, Address: n.Address, Country: n.CountryCode, Connected: n.IsConnected, Disabled: n.IsDisabled,
			PanelIPs: []remnawave.NodeIP{}, IPs: []FailoverRow{}, Points: []FailoverPoint{}, Running: r.running[n.UUID], Note: note}
		for _, ip := range n.IPs {
			if ip.Status != resolvedIP {
				row.PanelIPs = append(row.PanelIPs, ip)
			}
		}
		p := set.Pool(n.UUID)
		if p == nil {
			return row
		}
		row.Pool = p
		row.Points = failoverPoints(&set, probes, refs, n.UUID)
		on := hostsOn(hosts, p.IPs)
		if t, err := p.Target(flatHosts(on), n, inbounds); err == nil {
			row.Check = &FailoverCheck{Mode: t.Mode, Port: t.Port, SNI: t.SNI}
		}
		for _, ip := range p.IPs {
			x := FailoverRow{IP: ip, Hosts: []FailoverHost{}, FailoverIP: r.st.IPs[ip]}
			if x.Verdict == "" {
				x.Verdict = bans.VerdictUnknown
			}
			if x.Points == nil {
				x.Points = []bans.Point{}
			}
			for _, h := range on[ip] {
				x.Hosts = append(x.Hosts, FailoverHost{UUID: h.UUID, Remark: h.Remark, Port: h.Port, Disabled: h.IsDisabled})
			}
			row.IPs = append(row.IPs, x)
		}
		return row
	}
	nodes := a.nodes.Load()
	if nodes == nil {
		return v, nil
	}
	for _, n := range *nodes {
		v.Nodes = append(v.Nodes, row(n, r.notes[n.UUID]))
	}
	for _, p := range set.Pools { // a node deleted on the panel leaves its pool here
		if !slices.ContainsFunc(*nodes, func(n remnawave.Node) bool { return n.UUID == p.Node }) {
			v.Nodes = append(v.Nodes, row(remnawave.Node{UUID: p.Node}, noteNoNode))
		}
	}
	return v, nil
}
