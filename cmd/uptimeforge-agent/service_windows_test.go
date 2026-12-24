package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
	"github.com/wh3r3ar3you/uptimeforge/internal/proto"
	"github.com/wh3r3ar3you/uptimeforge/internal/update"
)

// The SID Windows itself documents for a service.
func TestServiceSID(t *testing.T) {
	const want = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	if got := serviceSID("TrustedInstaller"); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

// The whole way on a real Windows, as a user walks it: the hub's PowerShell
// command installs the service, which pings without administrator rights,
// takes a signed update, survives a second install and can be removed. It
// changes the machine, so it runs only where UF_TEST_SERVICE=1 (CI).
func TestServiceOnWindows(t *testing.T) {
	if os.Getenv("UF_TEST_SERVICE") != "1" {
		t.Skip("installs a real service: set UF_TEST_SERVICE=1")
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	builds := t.TempDir()
	build := func(v string) []byte {
		out := filepath.Join(builds, v+".exe")
		const pkg = "github.com/wh3r3ar3you/uptimeforge/internal/version."
		cmd := exec.Command("go", "build", "-o", out, "-ldflags",
			"-s -w -X "+pkg+"Version="+v+" -X "+pkg+"ReleaseKey="+base64.StdEncoding.EncodeToString(pub), ".")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build: %v\n%s", err, b)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const name = "uptimeforge-agent_windows_amd64.exe"
	files := func(v string, bin []byte) map[string][]byte {
		sum := sha256.Sum256(bin)
		sums := fmt.Appendf(nil, "%x  %s\n%x  %s\n", sum, name, sum, update.ArchiveName(v, "windows", "amd64"))
		return map[string][]byte{name: bin, "checksums.txt": sums, "checksums.txt.sig": update.Sign(priv, sums)}
	}
	v1, v2 := files("0.1.0", build("0.1.0")), files("0.2.0", build("0.2.0"))
	script, err := os.ReadFile("../../internal/api/install-agent.ps1")
	if err != nil {
		t.Fatal(err)
	}

	type seen struct {
		hello proto.Hello
		auth  string
	}
	hellos := make(chan seen, 32)
	results := make(chan checks.Result, 256)
	serve := make(chan map[string][]byte, 1) // what /download/ serves now
	serve <- v1
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if file, ok := strings.CutPrefix(r.URL.Path, "/download/"); ok {
			now := <-serve
			serve <- now
			if b, ok := now[file]; ok {
				w.Write(b)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		if r.URL.Path == "/install.ps1" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write([]byte(strings.ReplaceAll(string(script), "__HUB_URL__", "'"+srv.URL+"'")))
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		c.SetReadLimit(1 << 20)
		send := func(typ string, v any) {
			msg, _ := proto.Encode(typ, v)
			c.Write(r.Context(), websocket.MessageText, msg)
		}
		send(proto.TypeAssign, proto.Assign{Probe: "p", Checks: []checks.Spec{{
			ID: "ping", Type: "ping", Interval: checks.Duration(2 * time.Second), Timeout: checks.Duration(5 * time.Second),
			Params: map[string]string{"host": "127.0.0.1", "ping_count": "1"}}}})
		for {
			_, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			var env proto.Envelope
			json.Unmarshal(data, &env)
			switch env.Type {
			case proto.TypeHello:
				var h proto.Hello
				json.Unmarshal(env.Data, &h)
				hellos <- seen{h, r.Header.Get("Authorization")}
				now := <-serve
				serve <- now
				if string(now["checksums.txt"]) == string(v2["checksums.txt"]) && h.Version == "0.1.0" {
					send(proto.TypeUpdate, proto.Update{Version: "0.2.0"})
				}
			case proto.TypeResults:
				var rs proto.Results
				json.Unmarshal(env.Data, &rs)
				for _, x := range rs.Results {
					select {
					case results <- x:
					default:
					}
				}
			}
		}
	}))
	defer srv.Close()

	// Started from PowerShell 7, as on CI, Windows PowerShell inherits a
	// module path that hides some of its commands: the installer must cope,
	// the test's own questions are asked without it.
	inherit := func(cmd string) (string, error) {
		b, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd).CombinedOutput()
		return string(b), err
	}
	ps := func(cmd string) (string, error) {
		c := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd)
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(strings.ToLower(kv), "psmodulepath=") {
				c.Env = append(c.Env, kv)
			}
		}
		b, err := c.CombinedOutput()
		return string(b), err
	}
	installed := `C:\Program Files\UptimeForge\Agent\uptimeforge-agent.exe`
	state := `C:\Program Files\UptimeForge\Agent\state`
	logs := func() string { return logTail(filepath.Join(state, logName), 0) }
	defer func() { exec.Command(installed, "service", "uninstall").Run() }()
	install := func(token string) {
		t.Helper()
		out, err := inherit("$env:UF_TOKEN='" + token + "'; irm " + srv.URL + "/install.ps1 | iex; \"left: $env:UF_TOKEN\"")
		t.Log(out)
		if err != nil || !strings.Contains(out, "connected to the hub") || strings.Contains(out, token) {
			t.Fatalf("install: %v\nlog:\n%s", err, logs())
		}
	}
	waitVersion := func(v, token string) {
		t.Helper()
		for timeout := time.After(60 * time.Second); ; {
			select {
			case s := <-hellos:
				t.Logf("hello from %s, launcher %v, %s", s.hello.Version, s.hello.Launcher, s.hello.OS)
				if s.hello.Version == v && strings.Contains(s.auth, token) {
					if !s.hello.Launcher {
						t.Fatal("the service does not run the launcher")
					}
					return
				}
			case <-timeout:
				t.Fatalf("no agent %s with the token; log:\n%s", v, logs())
			}
		}
	}

	install("token-one")
	waitVersion("0.1.0", "token-one")
	select {
	case r := <-results:
		if r.CheckID != "ping" || r.Status != checks.Up {
			t.Fatalf("ping from the service: %+v", r)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("no ping result; log:\n%s", logs())
	}

	out, err := ps(`$s = Get-CimInstance Win32_Service -Filter "Name='UptimeForgeAgent'"; "$($s.State)|$($s.StartMode)|$($s.StartName)|$($s.PathName)"`)
	if err != nil || !strings.Contains(out, `Running|Auto|NT SERVICE\UptimeForgeAgent|"C:\Program Files\`) || strings.Contains(out, "token-one") {
		t.Fatalf("service: %v %s", err, out)
	}
	for _, p := range []string{state, filepath.Join(state, "token")} {
		out, err := ps(`(Get-Acl '` + p + `').Access | % { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique`)
		got := strings.Fields(out)
		if err != nil || len(got) != 3 || !strings.Contains(out, "S-1-5-18") || !strings.Contains(out, "S-1-5-32-544") || !strings.Contains(out, serviceSID(serviceName)) {
			t.Fatalf("%s is open to %q (%v)", p, got, err)
		}
	}

	// The hub is updated: on its next connection the agent takes 0.2.0.
	<-serve
	serve <- v2
	if out, err := ps("Restart-Service UptimeForgeAgent"); err != nil {
		t.Fatal(out, err)
	}
	waitVersion("0.2.0", "token-one")

	// A second install replaces the binary and the token.
	install("token-two")
	waitVersion("0.2.0", "token-two")

	// A download that does not match is refused and the service goes on.
	bad := files("0.2.0", v2[name])
	bad[name] = append([]byte(nil), v1[name]...)
	<-serve
	serve <- bad
	if out, err := inherit("$env:UF_TOKEN='x'; irm " + srv.URL + "/install.ps1 | iex"); err == nil || !strings.Contains(out, "checksum mismatch") {
		t.Fatalf("a wrong binary was installed: %v %s", err, out)
	}

	if b, err := exec.Command(installed, "service", "uninstall").CombinedOutput(); err != nil {
		t.Fatalf("uninstall: %v %s", err, b)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("the state dir is still there: %v", err)
	}
	if out, _ := ps("(Get-Process uptimeforge-agent -ErrorAction SilentlyContinue | Measure-Object).Count; (Get-Service UptimeForgeAgent -ErrorAction SilentlyContinue | Measure-Object).Count"); strings.Join(strings.Fields(out), " ") != "0 0" {
		t.Fatalf("processes and services left: %s", out)
	}
}
