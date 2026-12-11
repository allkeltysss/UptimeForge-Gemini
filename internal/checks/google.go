package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// google-region asks Google which country it places the probe's address in:
// the region field of the accounts sign-in page, the same answer ipregion.sh
// prints on its "Google" line and the one Google's services, Gemini among
// them, are offered by. Google refreshes its geo data now and then, and a
// node abroad can wake up "in Russia", where Gemini is not offered: what
// matters is the node's own address, so the check runs on the nodes
// themselves, or through a VPN link on a probe behind it.

// DefaultGeminiDenied are the countries Gemini (the app) is not offered in,
// from Google's list of supported countries and territories (support.google.com
// answer 13575153, December 2026). Mainland China has it for Workspace only.
const DefaultGeminiDenied = "RU,BY,CN,IR,KP,CU,SY,AF"

func init() {
	registerType(TypeInfo{
		Type: "google-region", Category: "web", Interval: Duration(15 * time.Minute),
		Fields: []Field{
			{Name: "deny_regions", Kind: "text", Required: true, Default: DefaultGeminiDenied},
			{Name: "ip_family", Kind: "select", Default: "both", Options: []string{"both", "ipv4", "ipv6"}},
		},
		target: func(map[string]string) string { return googleRegionHost },
		validate: func(p params) error {
			_, err := regionList(p["deny_regions"])
			return err
		},
	}, checkGoogleRegion)
}

// googleRegionURL is the page that names the region; replaced in tests.
var googleRegionURL = "https://" + googleRegionHost + "/v3/signin/identifier?flowName=GlifSetupAndroid"

const (
	googleRegionHost = "accounts.google.com"
	// googleUA is a desktop browser: the page is served to anyone, but the
	// form with the region in it is the one a browser gets.
	googleUA = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
	// googlePageLimit bounds what is read looking for the region: the page is
	// about 1.4 MB unpacked (200 KB on the wire) with the field near its end.
	googlePageLimit = 8 << 20
)

var (
	googleRegionRe = regexp.MustCompile(`name="region" value="([^"]*)"`)
	regionCodeRe   = regexp.MustCompile(`^[A-Z]{2}$`)
)

// regionList reads country codes separated by commas, spaces or lines.
func regionList(s string) ([]string, error) {
	var out []string
	for _, c := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
		c = strings.ToUpper(c)
		if !regionCodeRe.MatchString(c) {
			return nil, errors.New("parameter deny_regions must be two-letter country codes (RU, BY…), separated by commas")
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("parameter deny_regions needs at least one country code")
	}
	return out, nil
}

// regionAnswer is what Google said over one address family.
type regionAnswer struct {
	family string // IPv4, IPv6, or "" through an upstream proxy (it picks)
	region string
	reason string // when region is empty
	err    error
	// answered: Google sent a page (a region, a refusal, a page without the
	// field). Asking again in seconds would only hear the same.
	answered bool
}

func checkGoogleRegion(ctx context.Context, s *Spec, env *Env) Result {
	p := paramsOf(s)
	deny, err := regionList(p["deny_regions"])
	if err != nil {
		return fail("config", err)
	}
	families := map[string][]string{"ipv4": {"IPv4"}, "ipv6": {"IPv6"}}[p["ip_family"]]
	switch {
	case env.Via != nil:
		// The proxy chooses how it reaches Google, as it does for the users
		// behind it: one answer, whatever address it leaves from.
		families = []string{""}
	case families == nil:
		// Google often places the two addresses of one server in different
		// countries, and a node reaches Google over IPv6 when it has it.
		families = []string{"IPv4", "IPv6"}
	}
	answers := make([]regionAnswer, len(families))
	var wg sync.WaitGroup
	for i, fam := range families {
		wg.Go(func() { answers[i] = askGoogleRegion(ctx, env, fam) })
	}
	wg.Wait()
	return regionResult(answers, deny)
}

// regionResult judges the answers: a denied region over any family fails
// the check; a family that could not ask fails it only when no other one
// could (a server without IPv6 is not broken for it).
func regionResult(answers []regionAnswer, deny []string) Result {
	r := Result{Info: map[string]string{}}
	var denied []regionAnswer
	var got *regionAnswer
	for i, a := range answers {
		key := "region"
		if a.family != "" {
			key = "region_" + strings.ToLower(a.family)
		}
		if a.region == "" {
			r.Info[key] = "n/a (" + a.reason + ")"
			continue
		}
		r.Info[key] = a.region
		if got == nil {
			got = &answers[i]
		}
		if slices.Contains(deny, a.region) {
			denied = append(denied, a)
		}
	}
	switch {
	case len(denied) > 0:
		r.Status, r.Reason, r.Error = Down, "google_region", "Google region "+regionText(denied)
		r.Settled = true
	case got == nil:
		// What Google said beats a family the probe could not reach it over.
		i := max(slices.IndexFunc(answers, func(a regionAnswer) bool { return a.answered }), 0)
		a := answers[i]
		r.Status, r.Reason, r.Error = Down, a.reason, a.err.Error()
		r.Settled = a.answered
	}
	return r
}

// regionText names the denied regions with their families: "RU (IPv4,
// IPv6)", "RU (IPv4), BY (IPv6)", or "RU" through a proxy.
func regionText(denied []regionAnswer) string {
	var order []string
	fams := map[string][]string{}
	for _, a := range denied {
		if _, ok := fams[a.region]; !ok {
			order = append(order, a.region)
		}
		fams[a.region] = append(fams[a.region], a.family)
	}
	parts := make([]string, len(order))
	for i, reg := range order {
		parts[i] = reg
		if f := slices.DeleteFunc(fams[reg], func(s string) bool { return s == "" }); len(f) > 0 {
			parts[i] += " (" + strings.Join(f, ", ") + ")"
		}
	}
	return strings.Join(parts, ", ")
}

// askGoogleRegion fetches the page over one family ("" lets the dialer
// choose) and reads the region off it.
func askGoogleRegion(ctx context.Context, env *Env, family string) regionAnswer {
	a := regionAnswer{family: family}
	network := map[string]string{"IPv4": "tcp4", "IPv6": "tcp6"}[family]
	if network == "" {
		network = "tcp"
	}
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return env.Dial(ctx, network, addr)
		},
		TLSHandshakeTimeout: tlsHandshakeTimeout,
		DisableKeepAlives:   true,
	}}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, googleRegionURL, nil)
	if err != nil {
		a.reason, a.err = "config", plainErr(err)
		return a
	}
	req.Header.Set("User-Agent", googleUA)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		err = plainErr(err)
		a.reason, a.err = reasonOf(ctx, err), err
		return a
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		a.reason, a.err, a.answered = "http_status", fmt.Errorf("HTTP %d", resp.StatusCode), true
		return a
	}
	region, err := scanRegion(resp.Body)
	switch {
	case err != nil && ctx.Err() == nil && errors.Is(err, errNoRegion):
		a.reason, a.err, a.answered = "bad_response", err, true
	case err != nil:
		a.reason, a.err = reasonOf(ctx, err), err
	default:
		a.region = region
	}
	return a
}

var errNoRegion = errors.New("Google's page names no region")

// scanRegion reads r until the region field, keeping only a window of it in
// memory: the field sits about a megabyte into the page.
func scanRegion(r io.Reader) (string, error) {
	r = io.LimitReader(r, googlePageLimit)
	buf := make([]byte, 0, 64<<10)
	chunk := make([]byte, 32<<10)
	const keep = 256 // longer than the field: a match split between reads is found in the next window
	for {
		n, err := r.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if m := googleRegionRe.FindSubmatch(buf); m != nil {
			v := strings.ToUpper(string(bytes.TrimSpace(m[1])))
			if !regionCodeRe.MatchString(v) {
				return "", fmt.Errorf("%w: its region field holds %q", errNoRegion, clipText(v, 16))
			}
			return v, nil
		}
		if err == io.EOF {
			return "", errNoRegion
		}
		if err != nil {
			return "", err
		}
		if len(buf) > keep {
			buf = append(buf[:0], buf[len(buf)-keep:]...)
		}
	}
}

func clipText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
